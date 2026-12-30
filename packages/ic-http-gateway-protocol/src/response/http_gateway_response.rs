use bytes::Bytes;
use futures::stream::BoxStream;
use http::Response;
use http_body::Frame;
use http_body_util::{Either, Full, StreamBody};
use ic_agent::AgentError;
use std::fmt::Debug;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use crate::HttpGatewayError;

pub type CanisterResponse = Response<HttpGatewayResponseBody>;

/// A response from the HTTP gateway.
pub struct HttpGatewayResponse {
    /// The certified response, excluding uncertified headers.
    ///
    /// Response verification v1 certifies neither the status code nor the headers. If it is
    /// used, the original, uncertified headers are returned, except those that could redirect
    /// the client or set how long caches keep the response, such as `Cache-Control`, `Expires`
    /// and `Refresh`, which are dropped. A response with a 3xx or 410 status code is replaced
    /// with an error response.
    ///
    /// Whichever way the response is verified, and for error responses too, the headers that
    /// frame it are made to agree with its body. Hop-by-hop headers are removed, the ones that
    /// the `Connection` header nominates included. A `Content-Length` header is only kept if it
    /// is a single length: a full body gets its own length in place of it, and a streamed body
    /// fails unless it has exactly that length. A response that has no body on the wire, to a
    /// `HEAD` request or with status 1xx, 204, 205 or 304, has an empty body.
    pub canister_response: CanisterResponse,

    /// Additional metadata regarding the response.
    pub metadata: HttpGatewayResponseMetadata,
}

/// Additional metadata regarding the response.
#[derive(Debug, Clone)]
pub struct HttpGatewayResponseMetadata {
    /// Whether the original query call was upgraded to an update call.
    /// The reply of the update call is certified, including its status code and headers, but
    /// the callbacks with which it may stream the rest of its body are not verified (see
    /// [`Self::streamed_with_unverified_callbacks`]).
    pub upgraded_to_update_call: bool,

    /// The version of response verification that was used to verify the response.
    /// If the protocol fails before getting to the verification step, the
    /// original query call is upgraded to an update call, or the body is streamed with
    /// unverified callbacks (see [`Self::streamed_with_unverified_callbacks`]),
    /// this field will be `None`.
    ///
    /// It is 2 for a response for which the canister certifiably skips verification, though
    /// only the skip is certified, not the status code, headers and body of the response. Such
    /// a response has `no_certification` in its `IC-CertificateExpression` header.
    pub response_verification_version: Option<u16>,

    /// Whether the body is streamed with callbacks (the legacy streaming strategy) that are not
    /// verified: the body was not collected so it could be verified (see
    /// [`set_max_verified_streamed_body_size`](crate::HttpGatewayRequestBuilder::set_max_verified_streamed_body_size)),
    /// it follows the reply of an update call, or verification is skipped with
    /// [`unsafe_set_skip_verification`](crate::HttpGatewayRequestBuilder::unsafe_set_skip_verification).
    /// The status code and headers of such a response are not verified either, unless it is the
    /// reply of an update call. It is `false` if the canister certifiably skips verification for
    /// the response, and for a body that is streamed by stitching 206 responses, which are
    /// verified.
    pub streamed_with_unverified_callbacks: bool,

    /// The number of streaming callbacks (the legacy streaming strategy) made for the response,
    /// both to collect its body so it could be verified and to stream it.
    /// See [`StreamingCallbackCount`] for when to read it.
    pub streaming_callbacks: StreamingCallbackCount,

    /// The internal error that resulted in the HTTP response being an error response.
    pub internal_error: Option<HttpGatewayError>,
}

/// Counts the streaming callbacks made for a response.
///
/// The callbacks that collect a body so it can be verified are made before the response is
/// returned, but those that stream a body are only made while it is being read, so the count
/// keeps growing until the body ends: read it once the body has been read to get the total.
/// Clones share the count.
///
/// Requests for further chunks of a 206 response are not streaming callbacks, so they are not
/// counted.
#[derive(Debug, Clone, Default)]
pub struct StreamingCallbackCount(Arc<AtomicUsize>);

impl StreamingCallbackCount {
    /// Returns the number of streaming callbacks made so far.
    pub fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn increment(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub type HttpGatewayResponseBody = Either<ResponseBodyStream, Full<Bytes>>;

pub type ResponseBodyStream = StreamBody<BoxStream<'static, ResponseBodyStreamItem>>;

/// An item in a response body stream.
pub type ResponseBodyStreamItem = Result<Frame<Bytes>, AgentError>;
