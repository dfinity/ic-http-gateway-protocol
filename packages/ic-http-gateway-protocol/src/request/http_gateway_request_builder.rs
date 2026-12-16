use crate::{protocol::process_request, HttpGatewayResponse};
use bytes::Bytes;
use candid::Principal;
use http::Request;
use ic_agent::Agent;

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
}

impl<'a> HttpGatewayRequestBuilder<'a> {
    pub fn new(args: HttpGatewayRequestBuilderArgs<'a>) -> Self {
        Self {
            args,
            skip_verification: false,
            max_verified_streamed_body_size: None,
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
    /// is streamed without verification, starting with the part collected so far. Up to this
    /// many bytes, plus one streamed chunk, are collected in memory for each such response, and
    /// verifying the collected body takes a copy of it.
    ///
    /// If not set (the default), streamed bodies are not collected and are streamed without
    /// verification.
    ///
    /// The streamed body of a response to an update call is never collected, whatever the limit,
    /// since its streaming callbacks are uncertified query calls: it is streamed without
    /// verification. Only the reply of the update call itself is certified.
    ///
    /// A response whose body is streamed without verification has a streamed body
    /// ([`Either::Left`](http_body_util::Either::Left)), and its status code and headers are
    /// returned as the canister sent them, none of them verified.
    /// [`response_verification_version`](crate::HttpGatewayResponseMetadata::response_verification_version)
    /// is `None`, unless the canister certifiably skips verification for it. A gateway that must
    /// only serve verified responses has to reject the other ones itself.
    pub fn set_max_verified_streamed_body_size(
        &mut self,
        max_verified_streamed_body_size: Option<usize>,
    ) -> &mut Self {
        self.max_verified_streamed_body_size = max_verified_streamed_body_size;

        self
    }

    pub async fn send(self) -> HttpGatewayResponse {
        process_request(
            self.args.agent,
            self.args.request_args.canister_request,
            self.args.request_args.canister_id,
            self.skip_verification,
            self.max_verified_streamed_body_size,
        )
        .await
    }
}
