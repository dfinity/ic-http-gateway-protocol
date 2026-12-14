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
    /// If set, a streamed body that ends within the limit is verified like any other body, and a
    /// longer one is rejected unless verification is skipped, either with
    /// [`Self::unsafe_set_skip_verification`] or certifiably by the canister. Up to this many
    /// bytes, plus one streamed chunk, are collected in memory for each such response, and
    /// verifying the collected body takes a copy of it.
    ///
    /// A streamed body of a response to an update call cannot be verified, so if a limit is set,
    /// it is rejected whatever its size, unless verification is skipped with
    /// [`Self::unsafe_set_skip_verification`]. A canister cannot skip verification certifiably
    /// for such a response. Note that it is only rejected once the update call has been executed,
    /// so the call's changes to the canister's state are kept.
    ///
    /// If not set (the default), streamed bodies are not collected and are served without
    /// verification.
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
