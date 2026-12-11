//! Certifies responses in tests, with certificates signed by a test root key.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use candid::Principal;
use ic_certification::{fork, labeled, leaf, Certificate, HashTree};
use ic_http_certification::{
    utils::add_v2_certificate_header, DefaultCelExpression, HttpCertification,
    HttpCertificationPath, HttpCertificationTree, HttpCertificationTreeEntry, HttpRequest,
    HttpResponse, CERTIFICATE_EXPRESSION_HEADER_NAME, CERTIFICATE_HEADER_NAME,
};
use ic_verify_bls_signature::PrivateKey;
use sha2::{Digest, Sha256};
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

        let tree: HashTree = fork(
            labeled(
                "canister",
                labeled(
                    self.canister_id.as_slice(),
                    labeled("certified_data", leaf(certified_data.to_vec())),
                ),
            ),
            labeled("time", leaf(time_leb128)),
        );
        let message = [b"\x0Dic-state-root".as_slice(), &tree.digest()].concat();
        let signature = self.key.sign(&message).serialize().to_vec();
        serde_cbor::to_vec(&Certificate {
            tree,
            signature,
            delegation: None,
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
