//! Certifies responses in tests, with certificates signed by a test root key.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::Bytes;
use candid::{Encode, Principal};
use ic_agent::{
    agent::{Envelope, HttpService},
    to_request_id, Agent, AgentError, TransportCallResponse,
};
use ic_certification::{empty, fork, labeled, leaf, Certificate, Delegation, HashTree};
use ic_http_certification::{
    utils::add_v2_certificate_header, DefaultCelExpression, HttpCertification,
    HttpCertificationPath, HttpCertificationTree, HttpCertificationTreeEntry, HttpRequest,
    HttpResponse, CERTIFICATE_EXPRESSION_HEADER_NAME, CERTIFICATE_HEADER_NAME,
};
use ic_utils::interfaces::http_request::{
    HeaderField, HttpRequestStreamingCallback, HttpResponse as AgentResponse,
};
use ic_verify_bls_signature::PrivateKey;
use sha2::{Digest, Sha256};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{SystemTime, UNIX_EPOCH};

/// The DER prefix of a BLS12-381 root public key.
const DER_PREFIX: &[u8] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";

pub(crate) struct TestCertifier {
    key: PrivateKey,
    canister_id: Principal,
}

impl TestCertifier {
    pub(crate) fn new(canister_id: Principal) -> Self {
        let mut key = [0; PrivateKey::BYTES];
        key[PrivateKey::BYTES - 1] = 42;
        Self {
            key: PrivateKey::deserialize(&key).unwrap(),
            canister_id,
        }
    }

    /// The DER-encoded root key to verify the certificates with.
    pub(crate) fn root_key(&self) -> Vec<u8> {
        [DER_PREFIX, &self.key.public_key().serialize()].concat()
    }

    /// Returns a CBOR-encoded certificate of the canister's certified data, for the current time.
    fn certificate(&self, certified_data: [u8; 32]) -> Vec<u8> {
        self.certificate_of(labeled(
            "canister",
            labeled(
                self.canister_id.as_slice(),
                labeled("certified_data", leaf(certified_data.to_vec())),
            ),
        ))
    }

    /// Returns a CBOR-encoded certificate stating that the call with `request_id` was replied
    /// to with `reply`, for the current time.
    pub(crate) fn reply_certificate(&self, request_id: &[u8], reply: &[u8]) -> Vec<u8> {
        self.certificate_of(labeled(
            "request_status",
            labeled(
                request_id,
                fork(
                    labeled("reply", leaf(reply.to_vec())),
                    labeled("status", leaf(b"replied".to_vec())),
                ),
            ),
        ))
    }

    /// Returns the CBOR-encoded response of the `read_state` endpoint with a certificate of
    /// `metadata` as the canister's metadata tree, for the current time.
    pub(crate) fn read_state_reply(&self, metadata: HashTree) -> Vec<u8> {
        self.read_state_reply_with_delegation(metadata, None)
    }

    /// Returns the CBOR-encoded response of the `read_state` endpoint with a certificate that
    /// states that the canister has no metadata, but cannot be authenticated: its delegation, a
    /// certificate signed with the root key, proves that the subnet that it names has no
    /// canister ranges, so verifying the certificate fails with an absent path.
    pub(crate) fn read_state_reply_with_absent_delegation_path(&self) -> Vec<u8> {
        let delegation = Delegation {
            subnet_id: vec![5, 6, 7, 8],
            certificate: self.certificate_of(labeled("subnet", empty())),
        };
        self.read_state_reply_with_delegation(empty(), Some(delegation))
    }

    fn read_state_reply_with_delegation(
        &self,
        metadata: HashTree,
        delegation: Option<Delegation>,
    ) -> Vec<u8> {
        let certificate = self.certificate_with_delegation(
            labeled(
                "canister",
                labeled(self.canister_id.as_slice(), labeled("metadata", metadata)),
            ),
            delegation,
        );
        serde_cbor::to_vec(&serde_cbor::Value::Map(
            [(
                serde_cbor::Value::Text("certificate".to_string()),
                serde_cbor::Value::Bytes(certificate),
            )]
            .into(),
        ))
        .unwrap()
    }

    /// Returns a CBOR-encoded certificate of `tree`, whose labels must sort before "time",
    /// for the current time.
    fn certificate_of(&self, tree: HashTree) -> Vec<u8> {
        self.certificate_with_delegation(tree, None)
    }

    /// Like [Self::certificate_of], with `delegation` as the delegation of the certificate,
    /// which is signed with the root key whatever the delegation.
    fn certificate_with_delegation(
        &self,
        tree: HashTree,
        delegation: Option<Delegation>,
    ) -> Vec<u8> {
        let mut time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let mut time_leb128 = vec![];
        loop {
            let byte = (time & 0x7f) as u8;
            time >>= 7;
            if time == 0 {
                time_leb128.push(byte);
                break;
            }
            time_leb128.push(byte | 0x80);
        }

        let tree = fork(tree, labeled("time", leaf(time_leb128)));
        let message = [b"\x0Dic-state-root".as_slice(), &tree.digest()].concat();
        let signature = self.key.sign(&message).serialize().to_vec();
        serde_cbor::to_vec(&Certificate {
            tree,
            signature,
            delegation,
        })
        .unwrap()
    }

    /// Adds a response verification v1 certificate of the body for the request path.
    pub(crate) fn certify_v1(&self, request_path: &str, response: &mut HttpResponse) {
        let tree: HashTree = labeled(
            "http_assets",
            labeled(
                request_path.as_bytes(),
                leaf(Sha256::digest(response.body()).to_vec()),
            ),
        );
        let certificate = self.certificate(tree.digest());
        response.add_header((
            CERTIFICATE_HEADER_NAME.to_string(),
            format!(
                "certificate=:{}:, tree=:{}:",
                BASE64.encode(certificate),
                BASE64.encode(serde_cbor::to_vec(&tree).unwrap())
            ),
        ));
    }

    /// Adds a response verification v2 certificate of the response for the request,
    /// with the given certification expression.
    pub(crate) fn certify_v2(
        &self,
        request: &HttpRequest,
        response: &mut HttpResponse,
        cel_expr: &DefaultCelExpression,
    ) {
        response.add_header((
            CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(),
            cel_expr.to_string(),
        ));
        let certification = match cel_expr {
            DefaultCelExpression::Skip => HttpCertification::skip(),
            DefaultCelExpression::ResponseOnly(cel_expr) => {
                HttpCertification::response_only(cel_expr, response, None).unwrap()
            }
            DefaultCelExpression::Full(cel_expr) => {
                HttpCertification::full(cel_expr, request, response, None).unwrap()
            }
        };
        let path = HttpCertificationPath::exact(request.get_path().unwrap());
        let entry = HttpCertificationTreeEntry::new(path.clone(), certification);
        let mut tree = HttpCertificationTree::default();
        tree.insert(&entry);
        let witness = tree.witness(&entry, request.url()).unwrap();
        let certificate = self.certificate(tree.root_hash());
        add_v2_certificate_header(&certificate, response, &witness, &path.to_expr_path());
    }
}

/// Encodes the response as the canister's reply to `http_request`.
pub(crate) fn encode_http_response(response: &HttpResponse) -> Vec<u8> {
    encode_http_response_with_upgrade(response, None)
}

/// Encodes the response as the canister's reply to `http_request`, asking for the request to be
/// upgraded to an update call.
pub(crate) fn encode_upgrade_http_response(response: &HttpResponse) -> Vec<u8> {
    encode_http_response_with_upgrade(response, Some(true))
}

fn encode_http_response_with_upgrade(response: &HttpResponse, upgrade: Option<bool>) -> Vec<u8> {
    Encode!(
        &AgentResponse::<String, HttpRequestStreamingCallback<String>> {
            status_code: response.status_code().as_u16(),
            headers: response
                .headers()
                .iter()
                .map(|(name, value)| HeaderField(name.clone().into(), value.clone().into()))
                .collect(),
            body: response.body().to_vec(),
            streaming_strategy: None,
            upgrade,
        }
    )
    .unwrap()
}

type Reply = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;
type ReadStateReply = Box<dyn Fn(Principal) -> Vec<u8> + Send + Sync>;

/// Returns the CBOR-encoded response of the `read_state` endpoint for a request to `url`, made
/// for the canister in it, with `read_state_reply`.
pub(crate) fn read_state_reply_for(
    url: &str,
    read_state_reply: impl Fn(Principal) -> Vec<u8>,
) -> Vec<u8> {
    let canister_id = url
        .rsplit('/')
        .nth(1)
        .and_then(|id| Principal::from_text(id).ok())
        .unwrap_or_else(|| panic!("unexpected read_state request to {url}"));
    read_state_reply(canister_id)
}

/// Answers `read_state` requests for the canister with a certificate, signed with the root key
/// of [TestCertifier], stating that the canister has no metadata.
pub(crate) fn no_metadata_read_state_reply(canister_id: Principal) -> Vec<u8> {
    TestCertifier::new(canister_id).read_state_reply(empty())
}

/// A replica that answers every query, without signing it, with the candid-encoded reply that
/// `reply` returns for the CBOR-encoded query. It answers every update call the same way, with a
/// certificate signed with the root key of [TestCertifier], and every `read_state` request with
/// `read_state_reply` (by default, a certificate stating that the canister has no metadata).
pub(crate) struct MockReplica {
    reply: Reply,
    read_state_reply: ReadStateReply,
    pub(crate) calls: AtomicUsize,
}

impl MockReplica {
    pub(crate) fn new(reply: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Arc<Self> {
        Self::with_read_state_reply(reply, no_metadata_read_state_reply)
    }

    /// Like [Self::new], but answers `read_state` requests for a canister with the CBOR-encoded
    /// response that `read_state_reply` returns for it.
    pub(crate) fn with_read_state_reply(
        reply: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
        read_state_reply: impl Fn(Principal) -> Vec<u8> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            reply: Box::new(reply),
            read_state_reply: Box::new(read_state_reply),
            calls: AtomicUsize::new(0),
        })
    }

    /// Returns an agent that sends its requests to this replica and verifies certificates
    /// with `root_key`.
    pub(crate) fn agent(self: &Arc<Self>, root_key: Vec<u8>) -> Agent {
        let agent = Agent::builder()
            .with_url("http://localhost")
            .with_arc_http_middleware(self.clone())
            .with_verify_query_signatures(false)
            .build()
            .unwrap();
        agent.set_root_key(root_key);
        agent
    }
}

impl fmt::Debug for MockReplica {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockReplica").finish_non_exhaustive()
    }
}

/// Returns the CBOR-encoded response of the `call` endpoint to the CBOR-encoded `envelope` of an
/// update call: a certificate, signed with the root key of [TestCertifier], stating that the call
/// was replied to with `reply`.
pub(crate) fn certified_call_reply(envelope: &[u8], reply: &[u8]) -> Vec<u8> {
    let envelope: Envelope = serde_cbor::from_slice(envelope).unwrap();
    let request_id = to_request_id(envelope.content.as_ref()).unwrap();
    let certificate =
        TestCertifier::new(Principal::anonymous()).reply_certificate(&request_id[..], reply);
    serde_cbor::to_vec(&TransportCallResponse::Replied { certificate }).unwrap()
}

/// Encodes `{"status": "replied", "reply": {"arg": arg}}` as CBOR.
pub(crate) fn cbor_query_reply(arg: &[u8]) -> Vec<u8> {
    let mut cbor = vec![0xa2, 0x66];
    cbor.extend_from_slice(b"status");
    cbor.push(0x67);
    cbor.extend_from_slice(b"replied");
    cbor.push(0x65);
    cbor.extend_from_slice(b"reply");
    cbor.extend_from_slice(&[0xa1, 0x63]);
    cbor.extend_from_slice(b"arg");
    cbor.push(0x5a);
    cbor.extend_from_slice(&(arg.len() as u32).to_be_bytes());
    cbor.extend_from_slice(arg);
    cbor
}

impl HttpService for MockReplica {
    fn call<'a, 'async_trait>(
        &'a self,
        req: &'a (dyn Fn() -> Result<http::Request<Bytes>, AgentError> + Send + Sync),
        _max_retries: usize,
        _size_limit: Option<usize>,
    ) -> Pin<
        Box<dyn Future<Output = Result<http::Response<Bytes>, AgentError>> + Send + 'async_trait>,
    >
    where
        'a: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let request = req()?;
            if request.uri().path().ends_with("/read_state") {
                let reply = read_state_reply_for(request.uri().path(), &self.read_state_reply);
                return Ok(http::Response::new(Bytes::from(reply)));
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            let reply = (self.reply)(request.body());
            if request.uri().path().ends_with("/call") {
                let reply = certified_call_reply(request.body(), &reply);
                return Ok(http::Response::new(Bytes::from(reply)));
            }
            assert!(request.uri().path().ends_with("/query"));
            Ok(http::Response::new(Bytes::from(cbor_query_reply(&reply))))
        })
    }
}

/// Counts the bytes that each thread allocates, so that a test can bound the memory that
/// decoding a reply takes (see [allocated_bytes]).
struct CountingAllocator;

thread_local! {
    static ALLOCATED_BYTES: Cell<usize> = const { Cell::new(0) };
}

fn count_allocated_bytes(bytes: usize) {
    // the count is not available while a thread is torn down
    let _ =
        ALLOCATED_BYTES.try_with(|allocated| allocated.set(allocated.get().wrapping_add(bytes)));
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count_allocated_bytes(layout.size());
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count_allocated_bytes(new_size.saturating_sub(layout.size()));
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Returns the result of `f` and the bytes that the current thread allocates while it runs,
/// whether or not they are freed again.
pub(crate) fn allocated_bytes<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATED_BYTES.with(Cell::get);
    let result = f();
    (result, ALLOCATED_BYTES.with(Cell::get).wrapping_sub(before))
}
