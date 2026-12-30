use crate::{protocol::process_request, HttpGatewayResponse};
use bytes::Bytes;
use candid::Principal;
use http::Request;
use ic_agent::Agent;
use ic_response_verification::MIN_VERIFICATION_VERSION;

pub struct HttpGatewayRequestArgs {
    /// The request to make to the canister.
    pub canister_request: CanisterRequest,

    /// The id of the canister to make a request to.
    pub canister_id: Principal,
}

pub type CanisterRequest = Request<Bytes>;

pub struct HttpGatewayRequestBuilderArgs<'a> {
    pub request_args: HttpGatewayRequestArgs,
    pub agent: &'a Agent,
}

pub struct HttpGatewayRequestBuilder<'a> {
    args: HttpGatewayRequestBuilderArgs<'a>,
    skip_verification: bool,
    max_verified_streamed_body_size: Option<usize>,
    max_verified_streamed_body_callbacks: Option<usize>,
    min_verification_version: u8,
}

impl<'a> HttpGatewayRequestBuilder<'a> {
    pub fn new(args: HttpGatewayRequestBuilderArgs<'a>) -> Self {
        Self {
            args,
            skip_verification: false,
            max_verified_streamed_body_size: None,
            max_verified_streamed_body_callbacks: None,
            min_verification_version: MIN_VERIFICATION_VERSION,
        }
    }

    pub fn unsafe_set_skip_verification(&mut self, skip_verification: bool) -> &mut Self {
        self.skip_verification = skip_verification;

        self
    }

    /// Sets the largest body, in bytes, of a response with a callback streaming strategy that is
    /// collected so it can be verified.
    ///
    /// If set, a streamed body that ends within the limit, and within 1000 callbacks, is verified
    /// like any other body: if verification fails, an error response is returned. A longer body
    /// is streamed without verification, starting with the part collected so far. A body that
    /// is within the limit, but does not end within 1000 callbacks, is rejected, since no
    /// callbacks would be left to stream the rest of it. Up to this many bytes, plus one streamed
    /// chunk, are collected in memory for each such response, and verifying the collected body
    /// takes a copy of it. Besides, each response with a callback streaming strategy keeps one
    /// streaming token, whatever the limit, for as long as its body is collected or streamed. A
    /// reply whose token, together with any field that is not part of the interface, takes more
    /// than [`MAX_STREAMING_TOKEN_DECODING_COST`](crate::MAX_STREAMING_TOKEN_DECODING_COST) to
    /// decode is rejected, which bounds the token's size. This holds for every reply, with or
    /// without a streaming strategy.
    ///
    /// If not set (the default), streamed bodies are not collected and are streamed without
    /// verification.
    ///
    /// [`set_max_verified_streamed_body_callbacks`](Self::set_max_verified_streamed_body_callbacks)
    /// also limits the callbacks made to collect it.
    ///
    /// A streamed body that does not end within 1000 callbacks in all, those that collect it
    /// included, fails instead of ending as if it were complete.
    ///
    /// The streamed body of a response to an update call is never collected, whatever the limit,
    /// since its streaming callbacks are uncertified query calls: it is streamed without
    /// verification. Its status code, headers and initial body come from the reply of the update
    /// call, which is certified.
    ///
    /// A response whose body is streamed without verification is marked with
    /// [`streamed_with_unverified_callbacks`](crate::HttpGatewayResponseMetadata::streamed_with_unverified_callbacks).
    /// Unless it is the reply of an update call, its status code and headers are returned as the
    /// canister sent them, none of them verified, and
    /// [`response_verification_version`](crate::HttpGatewayResponseMetadata::response_verification_version)
    /// is `None`. A response for which the canister certifiably skips verification is not
    /// marked. A gateway that must only serve verified responses has to reject the marked ones
    /// itself.
    pub fn set_max_verified_streamed_body_size(
        &mut self,
        max_verified_streamed_body_size: Option<usize>,
    ) -> &mut Self {
        self.max_verified_streamed_body_size = max_verified_streamed_body_size;

        self
    }

    /// Sets the most callbacks made to collect a body streamed with a callback streaming
    /// strategy so it can be verified (see
    /// [`set_max_verified_streamed_body_size`](Self::set_max_verified_streamed_body_size)).
    ///
    /// The callbacks that collect a body are made one after the other before the response is
    /// returned, so a body in many small chunks can take long to collect, even within the size
    /// limit. If set, a body that does not end within this many callbacks is streamed without
    /// verification, like one that exceeds the size limit, starting with the part collected so
    /// far. If not set (the default), a body is collected until it ends or exceeds the size
    /// limit, with up to 1000 callbacks.
    ///
    /// Has no effect unless a size limit is set, since streamed bodies are not collected
    /// otherwise.
    pub fn set_max_verified_streamed_body_callbacks(
        &mut self,
        max_verified_streamed_body_callbacks: Option<usize>,
    ) -> &mut Self {
        self.max_verified_streamed_body_callbacks = max_verified_streamed_body_callbacks;

        self
    }

    /// Sets the lowest response verification version with which a response is accepted
    /// (1 by default).
    ///
    /// Responses are requested with the highest version that is supported. A response verified
    /// with a version below this one is rejected with an error response. Whatever this setting,
    /// a response verified with a lower version than requested is only accepted if the certified
    /// `supported_certificate_versions` metadata of the canister is absent, or lists no higher
    /// version that is supported. A canister that can be verified with a higher version without
    /// listing it there is not protected by this check: set the lowest accepted version here to
    /// refuse lower ones whatever the metadata.
    ///
    /// This setting only constrains the responses that are verified: it does not require a
    /// response to be verified. A response whose body is streamed without verification, as every
    /// body streamed with callbacks is by default (see
    /// [`set_max_verified_streamed_body_size`](Self::set_max_verified_streamed_body_size)), is
    /// returned with a status code and headers that no version has verified, unless it is the
    /// reply of an update call. A gateway that must only serve responses verified with at least
    /// this version has to reject the responses marked with
    /// [`streamed_with_unverified_callbacks`](crate::HttpGatewayResponseMetadata::streamed_with_unverified_callbacks)
    /// itself. Nor is a response verified if verification is skipped (see
    /// [`unsafe_set_skip_verification`](Self::unsafe_set_skip_verification)).
    ///
    /// Such a gateway also has to reject the responses for which the canister certifiably skips
    /// verification. The skip is certified with version 2, so the response is accepted with
    /// this setting and reported with
    /// [`response_verification_version`](crate::HttpGatewayResponseMetadata::response_verification_version)
    /// 2, but its status code, headers and body are not certified. It is returned as the
    /// canister sent it, and is told apart by the `no_certification` in its
    /// `IC-CertificateExpression` header, which is certified. A response with more than one such
    /// header, or whose `Connection` header would have it removed, is rejected, so the response
    /// is returned with the one that was verified.
    pub fn set_min_verification_version(&mut self, min_verification_version: u8) -> &mut Self {
        self.min_verification_version = min_verification_version;

        self
    }

    pub async fn send(self) -> HttpGatewayResponse {
        process_request(
            self.args.agent,
            self.args.request_args.canister_request,
            self.args.request_args.canister_id,
            self.skip_verification,
            self.max_verified_streamed_body_size,
            self.max_verified_streamed_body_callbacks,
            self.min_verification_version,
        )
        .await
    }
}
