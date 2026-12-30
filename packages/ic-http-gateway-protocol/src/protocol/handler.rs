use super::{check_certificate_expression_header, validate};
use crate::{
    decode_reply, get_206_stream_response_body_and_total_length, get_206_trusted_headers,
    get_body_and_streaming_body_with_callback_limit, is_content_range_trusted, AgentResponseAny,
    CanisterRequest, CanisterResponse, HttpGatewayError, HttpGatewayResponse,
    HttpGatewayResponseBody, HttpGatewayResponseMetadata, HttpGatewayResult, ResponseBodyStream,
    StreamingCallbackCount, ACCEPT_ENCODING_HEADER_NAME, CACHE_HEADER_NAME,
    UNCERTIFIED_CONTENT_RANGE_ERROR, V1_DENIED_HEADER_NAMES,
};
use candid::{CandidType, Principal};
use futures::{stream, StreamExt};
use http::header as http_header;
use http::{Method, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Either, Full, StreamBody};
use ic_agent::{
    agent::{RejectCode, RejectResponse},
    Agent, AgentError,
};
use ic_http_certification::{HttpRequest, HttpResponse, CERTIFICATE_EXPRESSION_HEADER_NAME};
use ic_response_verification::MAX_VERIFICATION_VERSION;
use ic_utils::{
    call::SyncCall,
    interfaces::{
        http_request::{HeaderField, StreamingStrategy},
        HttpRequestCanister,
    },
};

/// The argument of `http_request_update`, as `HttpRequestCanister::http_request_update` encodes it.
/// The update call is made with the agent, which gives the reply bytes, so that the reply is
/// decoded with [`decode_reply`].
#[derive(CandidType)]
struct HttpUpdateRequest<'a> {
    method: &'a str,
    url: &'a str,
    headers: Vec<HeaderField<'a>>,
    body: &'a [u8],
}

fn create_err_response(status_code: StatusCode, msg: &str) -> CanisterResponse {
    let mut response = Response::new(HttpGatewayResponseBody::Right(Full::from(
        msg.as_bytes().to_vec(),
    )));
    *response.status_mut() = status_code;

    // Error messages can contain uncertified text (e.g. a query reject message),
    // so make sure clients never interpret them as active content.
    let headers = response.headers_mut();
    headers.insert(
        http_header::CONTENT_TYPE,
        http_header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        http_header::X_CONTENT_TYPE_OPTIONS,
        http_header::HeaderValue::from_static("nosniff"),
    );

    response
}

/// Headers of the canister response that describe how its message is framed or how its connection
/// is managed. They do not apply to the response returned to the HTTP server, which frames it from
/// its body, so they are never copied from the canister response.
const HOP_BY_HOP_HEADERS: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Makes the framing headers of `response`, whose other headers may come from the canister,
/// agree with its body, so that an HTTP server never sends a body that its headers contradict.
/// `method` is the method of the request that it answers.
///
/// Hop-by-hop headers are removed, the ones that the `Connection` header nominates included. A
/// `Content-Length` header is kept only if it is one decimal length: a known-length body gets its
/// own length in place of it, and a streamed body fails unless it has exactly that length (see
/// [with_exact_length]).
///
/// A response that has no body on the wire gets an empty body, whichever HTTP server sends it.
/// It keeps the length it states, e.g. that of a `GET` response, if it answers a `HEAD` request
/// or has status 304. One that answers a `HEAD` request without stating a length gets the length
/// of the body that it came with, which an HTTP server would have stated for that body. With
/// status 1xx or 204, or 2xx in answer to a `CONNECT` request, it never
/// has a `Content-Length` header, which HTTP forbids for these responses (RFC 9110, section 8.6).
/// Nor has it one with status 205, which must not have content either (section 15.3.6).
fn frame_response(response: CanisterResponse, method: &Method) -> CanisterResponse {
    let (mut parts, body) = response.into_parts();
    // The headers that the `Connection` header nominates are hop-by-hop as well, and are removed
    // with it (RFC 9110, section 7.6.1). Only a `Connection` header of the response as it is
    // returned counts: one that verification left out of it, as it is not certified, must not
    // remove certified headers.
    let nominated_headers = parts
        .headers
        .get_all(http_header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|name| http_header::HeaderName::from_bytes(name.trim_ascii()).ok())
        .collect::<Vec<_>>();
    for name in nominated_headers {
        parts.headers.remove(name);
    }
    for name in HOP_BY_HOP_HEADERS {
        parts.headers.remove(name);
    }

    let mut lengths = parts.headers.get_all(http_header::CONTENT_LENGTH).iter();
    let content_length = match (lengths.next(), lengths.next()) {
        (Some(value), None)
            if !value.is_empty() && value.as_bytes().iter().all(u8::is_ascii_digit) =>
        {
            value
                .to_str()
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
        }
        _ => None,
    };
    let forbids_content_length = parts.status.is_informational()
        || parts.status == StatusCode::NO_CONTENT
        || parts.status == StatusCode::RESET_CONTENT
        || (method == Method::CONNECT && parts.status.is_success());
    let has_body = method != Method::HEAD
        && !forbids_content_length
        && parts.status != StatusCode::NOT_MODIFIED;

    let body = match (body, content_length) {
        // Not every HTTP server leaves out the body of such a response: an HTTP/2 server may
        // send its frames. So the body is replaced with an empty one.
        (body, content_length) if !has_body => {
            if content_length.is_none() || forbids_content_length {
                parts.headers.remove(http_header::CONTENT_LENGTH);
            }
            // The length of a response to a `HEAD` request or with status 304 is that of
            // another response, with a body. An HTTP server may take the length of a response
            // from its body, so the empty body must not make it state a length of zero.
            let states_no_length = content_length.is_none() && !forbids_content_length;
            match body {
                Either::Right(body) => {
                    // The response to a `GET` request would have the length of this body.
                    let length = body.size_hint().lower();
                    if states_no_length && method == Method::HEAD && length > 0 {
                        parts.headers.insert(
                            http_header::CONTENT_LENGTH,
                            http_header::HeaderValue::from(length),
                        );
                    }
                    Either::Right(Full::default())
                }
                // the length of a streamed body is not known: nor is that of the empty one
                Either::Left(_) if states_no_length => {
                    Either::Left(StreamBody::new(stream::empty().boxed()))
                }
                Either::Left(_) => Either::Right(Full::default()),
            }
        }
        (Either::Right(body), _) => {
            if parts.headers.contains_key(http_header::CONTENT_LENGTH) {
                // a `Full` body knows its exact length
                parts.headers.insert(
                    http_header::CONTENT_LENGTH,
                    http_header::HeaderValue::from(body.size_hint().lower()),
                );
            }
            Either::Right(body)
        }
        (Either::Left(body), Some(length)) => {
            if length == 0 {
                // An HTTP/1.1 server does not read the body of a response whose header says
                // that it is empty, so the header is left out for the body to be read, and to
                // fail unless it is empty.
                parts.headers.remove(http_header::CONTENT_LENGTH);
            }
            Either::Left(with_exact_length(body, length))
        }
        (Either::Left(body), None) => {
            parts.headers.remove(http_header::CONTENT_LENGTH);
            Either::Left(body)
        }
    };

    Response::from_parts(parts, body)
}

/// Fails `body` unless it has exactly `length` bytes, so that a stream that ends without an error
/// always agrees with its `Content-Length` header.
///
/// The frame that completes the length is only passed on once the body has ended without an
/// error. An HTTP/1.1 server stops reading a body once it has the length of its header, so it
/// would send a complete response without seeing that the body goes on or fails after it.
fn with_exact_length(body: ResponseBodyStream, length: u64) -> ResponseBodyStream {
    struct State {
        body: ResponseBodyStream,
        /// The length that the frames passed on or held back so far leave.
        remaining: u64,
        /// The last frame, held back once no length remains.
        held_frame: Option<Frame<bytes::Bytes>>,
        ended: bool,
    }

    let length_error = move || {
        AgentError::InvalidHttpResponse(format!(
            "Streamed body does not have the length of its Content-Length header: {length}"
        ))
    };
    let state = State {
        body,
        remaining: length,
        held_frame: None,
        ended: false,
    };
    let frames = stream::unfold(state, move |mut state| async move {
        if state.ended {
            return None;
        }
        let item = loop {
            match state.body.next().await {
                Some(Ok(frame)) => {
                    let len = frame.data_ref().map_or(0, |data| data.len() as u64);
                    if len > state.remaining {
                        break Err(length_error());
                    }
                    state.remaining -= len;
                    if state.remaining > 0 {
                        break Ok(frame);
                    }
                    if let Some(held_frame) = state.held_frame.replace(frame) {
                        break Ok(held_frame);
                    }
                }
                Some(Err(e)) => break Err(e),
                None if state.remaining > 0 => break Err(length_error()),
                None => {
                    state.ended = true;
                    break Ok(state.held_frame.take()?);
                }
            }
        };
        state.ended |= item.is_err();
        Some((item, state))
    });

    StreamBody::new(frames.boxed())
}

/// Whether the canister may certifiably skip verification for a response, as its
/// `IC-CertificateExpression` header claims: only verification can tell whether it does.
/// The expression of a skip always has a `no_certification` field.
fn may_skip_certification(headers: &[HeaderField]) -> bool {
    headers.iter().any(|HeaderField(name, value)| {
        name.eq_ignore_ascii_case(CERTIFICATE_EXPRESSION_HEADER_NAME)
            && value.contains("no_certification")
    })
}

/// Whether a header of a response verified with v1, which does not certify headers, is
/// dropped: `Cache-Control` and the targeted variants such as `CDN-Cache-Control`, and the
/// other headers that could redirect the client, make a proxy in front of the gateway replace
/// the response, or set how long caches keep the response.
fn is_v1_denied_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with(CACHE_HEADER_NAME) || V1_DENIED_HEADER_NAMES.contains(&name.as_str())
}

/// Whether an `Accept-Encoding` header with `values`, one for each of its lines, excludes the
/// `identity` coding: with `identity;q=0`, or with `*;q=0` and no weight for `identity`.
fn excludes_identity_coding<'a>(values: impl Iterator<Item = &'a str> + Clone) -> bool {
    // The weights of a coding, one for each time the header lists it: 1 unless its `q`
    // parameter gives another.
    let weights = |name: &str| {
        values
            .clone()
            .flat_map(|value| value.split(','))
            .filter_map(|encoding| {
                let mut parts = encoding.split(';').map(str::trim);
                parts
                    .next()
                    .filter(|coding| coding.eq_ignore_ascii_case(name))?;
                let weight = parts.find_map(|parameter| {
                    let (key, weight) = parameter.split_once('=')?;
                    key.trim()
                        .eq_ignore_ascii_case("q")
                        .then(|| weight.trim().parse::<f32>().ok())
                        .flatten()
                });
                Some(weight.unwrap_or(1.0))
            })
            .collect::<Vec<_>>()
    };
    // Any weight of 0 for the coding excludes it, even if the header lists it again.
    let identity_weights = weights("identity");
    if identity_weights.is_empty() {
        weights("*").contains(&0.0)
    } else {
        identity_weights.contains(&0.0)
    }
}

/// Returns the value that a line of the `Accept-Encoding` header with `value` is sent to the
/// canister with: the `identity` coding is added to it, unless the header excludes that coding
/// (see [excludes_identity_coding]).
fn sent_accept_encoding(value: &str, excludes_identity: bool) -> String {
    let mut encodings = value.split(',').map(|s| s.trim()).collect::<Vec<_>>();
    if !excludes_identity && !encodings.iter().any(|s| s.eq_ignore_ascii_case("identity")) {
        encodings.push("identity");
    };

    encodings.join(", ")
}

fn convert_request(request: CanisterRequest) -> HttpGatewayResult<HttpRequest<'static>> {
    let uri = request.uri();
    let mut url = uri.path().to_string();
    if let Some(query) = uri.query() {
        url.push('?');
        url.push_str(query);
    }

    Ok(HttpRequest::builder()
        .with_method(request.method().clone())
        .with_url(url)
        .with_headers(
            request
                .headers()
                .into_iter()
                .map(|(name, value)| {
                    Ok((
                        name.to_string(),
                        value
                            .to_str()
                            .map_err(|_| HttpGatewayError::HeaderValueParsingError {
                                header_name: name.to_string(),
                            })?
                            .to_string(),
                    ))
                })
                .collect::<HttpGatewayResult<Vec<_>>>()?,
        )
        .with_body(request.body().to_vec())
        .build())
}

pub async fn process_request(
    agent: &Agent,
    request: CanisterRequest,
    canister_id: Principal,
    skip_verification: bool,
    max_verified_streamed_body_size: Option<usize>,
    max_verified_streamed_body_callbacks: Option<usize>,
    min_verification_version: u8,
) -> HttpGatewayResponse {
    let method = request.method().clone();
    let response = process_request_unframed(
        agent,
        request,
        canister_id,
        skip_verification,
        max_verified_streamed_body_size,
        max_verified_streamed_body_callbacks,
        min_verification_version,
    )
    .await;

    // Every response is framed, the error responses included: they have no body either in
    // answer to a `HEAD` request.
    HttpGatewayResponse {
        canister_response: frame_response(response.canister_response, &method),
        metadata: response.metadata,
    }
}

/// Returns the response to `request`, before its framing headers are made to agree with its
/// body (see [frame_response]).
async fn process_request_unframed(
    agent: &Agent,
    request: CanisterRequest,
    canister_id: Principal,
    skip_verification: bool,
    max_verified_streamed_body_size: Option<usize>,
    max_verified_streamed_body_callbacks: Option<usize>,
    min_verification_version: u8,
) -> HttpGatewayResponse {
    let streaming_callbacks = StreamingCallbackCount::default();

    let mut http_request = match convert_request(request) {
        Ok(http_request) => http_request,
        Err(e) => {
            return HttpGatewayResponse {
                canister_response: create_err_response(
                    StatusCode::BAD_REQUEST,
                    &format!("Failed to parse request: {}", e),
                ),
                metadata: HttpGatewayResponseMetadata {
                    upgraded_to_update_call: false,
                    response_verification_version: None,
                    streamed_with_unverified_callbacks: false,
                    streaming_callbacks: streaming_callbacks.clone(),
                    internal_error: Some(e),
                },
            }
        }
    };

    let canister = HttpRequestCanister::create(agent, canister_id);
    let mut is_range_request = false;
    // The headers that the request is sent to the canister with. Its response is verified for
    // the request with these headers, the one that the canister receives and can certify, and
    // so are the further chunks of a 206 response, which are requested with them as well, so
    // that the canister selects the same representation for every chunk.
    let excludes_identity = excludes_identity_coding(
        http_request
            .headers()
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(ACCEPT_ENCODING_HEADER_NAME))
            .map(|(_, value)| value.as_str()),
    );
    let sent_headers = http_request
        .headers()
        .iter()
        .filter(|(name, _)| name != "x-request-id")
        .map(|(name, value)| {
            if name.eq_ignore_ascii_case(ACCEPT_ENCODING_HEADER_NAME) {
                return (name.clone(), sent_accept_encoding(value, excludes_identity));
            } else if name.eq_ignore_ascii_case(http_header::RANGE.as_ref())
                || name.eq_ignore_ascii_case(http_header::IF_RANGE.as_ref())
            {
                is_range_request = true;
            }

            (name.clone(), value.clone())
        })
        .collect::<Vec<_>>();
    *http_request.headers_mut() = sent_headers;
    let header_fields = http_request
        .headers()
        .iter()
        .map(|(name, value)| HeaderField(name.into(), value.into()))
        .collect::<Vec<HeaderField>>()
        .into_iter();

    let query_result = canister
        .http_request(
            http_request.method().as_str(),
            http_request.url(),
            header_fields.clone(),
            http_request.body(),
            Some(&u16::from(MAX_VERIFICATION_VERSION)),
        )
        .call_raw()
        .await
        .and_then(|reply| decode_reply::<(AgentResponseAny,)>(&reply));

    let agent_response = match query_result {
        Ok((response,)) => response,
        Err(e) => {
            return HttpGatewayResponse {
                canister_response: handle_agent_error(&e),
                metadata: HttpGatewayResponseMetadata {
                    upgraded_to_update_call: false,
                    response_verification_version: None,
                    streamed_with_unverified_callbacks: false,
                    streaming_callbacks: streaming_callbacks.clone(),
                    internal_error: Some(e.into()),
                },
            };
        }
    };

    let is_update_call = agent_response.upgrade == Some(true);
    let mut agent_response: AgentResponseAny = if is_update_call {
        let update_result = match candid::encode_one(HttpUpdateRequest {
            method: http_request.method().as_str(),
            url: http_request.url(),
            headers: header_fields.clone().collect(),
            body: http_request.body(),
        }) {
            Ok(arg) => agent
                .update(&canister_id, "http_request_update")
                .with_arg(arg)
                .call_and_wait()
                .await
                .and_then(|reply| decode_reply::<(AgentResponseAny,)>(&reply)),
            Err(e) => Err(AgentError::CandidError(Box::new(e))),
        };

        match update_result {
            Ok((response,)) => response,
            Err(e) => {
                return HttpGatewayResponse {
                    canister_response: handle_agent_error(&e),
                    metadata: HttpGatewayResponseMetadata {
                        upgraded_to_update_call: true,
                        response_verification_version: None,
                        streamed_with_unverified_callbacks: false,
                        streaming_callbacks: streaming_callbacks.clone(),
                        internal_error: Some(e.into()),
                    },
                };
            }
        }
    } else {
        agent_response
    };

    // The `IC-CertificateExpression` header that is returned with the response must be the one
    // that it is verified with, whichever way its body is served.
    if !skip_verification {
        if let Err(e) = check_certificate_expression_header(&agent_response.headers) {
            return HttpGatewayResponse {
                canister_response: create_err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Response verification failed: {}", e),
                ),
                metadata: HttpGatewayResponseMetadata {
                    upgraded_to_update_call: is_update_call,
                    response_verification_version: None,
                    streamed_with_unverified_callbacks: false,
                    streaming_callbacks: streaming_callbacks.clone(),
                    internal_error: Some(e.into()),
                },
            };
        }
    }

    // Only the update call reply itself is certified. Streaming callbacks are fetched with
    // uncertified query calls, so they can never be verified. The body of such a response is
    // therefore never collected, but streamed like any other streamed body that is not verified.
    let max_verified_streamed_body_size =
        max_verified_streamed_body_size.filter(|_| !is_update_call);

    // The streaming callback is taken from the response, which is not certified at this point,
    // so only allow callbacks to the canister that is being served.
    let response_body = match &agent_response.streaming_strategy {
        Some(StreamingStrategy::Callback(callback_strategy))
            if callback_strategy.callback.0.principal != canister_id =>
        {
            Err(AgentError::InvalidHttpResponse(format!(
                "Streaming callback canister {} does not match the requested canister {}",
                callback_strategy.callback.0.principal, canister_id
            )))
        }
        // A 206 response to a non-range request is stitched with further Range requests, so,
        // like those, it must not stream its body with callbacks.
        Some(StreamingStrategy::Callback(_))
            if agent_response.status_code == StatusCode::PARTIAL_CONTENT.as_u16()
                && !is_range_request =>
        {
            Err(AgentError::InvalidHttpResponse(
                "unexpected StreamingStrategy in 206 response".to_string(),
            ))
        }
        _ => {
            get_body_and_streaming_body_with_callback_limit(
                agent,
                &agent_response.body,
                // The token is moved into the body stream, so that it is not kept twice.
                agent_response.streaming_strategy.take(),
                max_verified_streamed_body_size,
                max_verified_streamed_body_callbacks,
                &streaming_callbacks,
            )
            .await
        }
    };

    let response_body = match response_body {
        Ok(response_body) => response_body,
        Err(e) => {
            return HttpGatewayResponse {
                canister_response: create_err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Failed to parse response body: {}", e),
                ),
                metadata: HttpGatewayResponseMetadata {
                    upgraded_to_update_call: is_update_call,
                    response_verification_version: None,
                    streamed_with_unverified_callbacks: false,
                    streaming_callbacks: streaming_callbacks.clone(),
                    internal_error: Some(e.into()),
                },
            }
        }
    };

    // There is no need to verify the response if the request was upgraded to an update call,
    // because the update call reply is certified. Its streamed body, if any, is not verified
    // (see above).
    // Nor is a streamed body: only a certified skip of verification would be kept for its
    // response (see below), so verification is only attempted if the response claims one.
    let validation_info = if !is_update_call
        && (matches!(response_body, Either::Right(_))
            || may_skip_certification(&agent_response.headers))
    {
        // Streamed bodies are only verified if they fit within the configured size limit.
        // Verifying longer streams would require to join all the chunks and this could
        // cause memory issues and possibly create DOS attack vectors.
        let body = match &response_body {
            // this unwrap should never panic because `Either::Right` will always have a full body
            Either::Right(body) => body.clone().collect().await.unwrap().to_bytes().to_vec(),
            // The body is streamed: no size limit for verified streamed bodies is set, or the body
            // is too long to be verified. Only a certified skip of verification is kept below,
            // which does not depend on the body, so an empty body is checked rather than copying
            // the initial one for nothing.
            Either::Left(_) => vec![],
        };

        let status_code = match StatusCode::from_u16(agent_response.status_code) {
            Ok(status) => status,
            Err(e) => {
                return HttpGatewayResponse {
                    canister_response: create_err_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Invalid canister response status code: {}", e),
                    ),
                    metadata: HttpGatewayResponseMetadata {
                        upgraded_to_update_call: is_update_call,
                        response_verification_version: None,
                        streamed_with_unverified_callbacks: false,
                        streaming_callbacks: streaming_callbacks.clone(),
                        internal_error: Some(http::Error::from(e).into()),
                    },
                };
            }
        };
        let response = HttpResponse::builder()
            .with_status_code(status_code)
            .with_headers(
                agent_response
                    .headers
                    .iter()
                    .map(|HeaderField(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            )
            .with_body(body)
            .build();

        let validation_result = validate(
            agent,
            &canister_id,
            http_request.clone(),
            response,
            skip_verification,
            min_verification_version,
        )
        .await;

        match (&response_body, validation_result) {
            (Either::Right(_), Ok(validation_info)) => validation_info,
            (Either::Right(_), Err(e)) => {
                return HttpGatewayResponse {
                    canister_response: create_err_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Response verification failed: {}", e),
                    ),
                    metadata: HttpGatewayResponseMetadata {
                        upgraded_to_update_call: is_update_call,
                        response_verification_version: None,
                        streamed_with_unverified_callbacks: false,
                        streaming_callbacks: streaming_callbacks.clone(),
                        internal_error: Some(e),
                    },
                };
            }
            // The body of a streamed response was not checked above, so it is served without
            // verification, whatever the result, unless the canister certifiably skips
            // verification, which holds whatever the body.
            (Either::Left(_), validation_result) => validation_result
                .ok()
                .flatten()
                .filter(|info| info.verification_version >= 2 && info.response.is_none()),
        }
    } else {
        None
    };

    let response_verification_version = validation_info.as_ref().map(|e| e.verification_version);

    // Only a body streamed with callbacks is a stream at this point, before a 206 response is
    // stitched below. Its callbacks are not verified, unless the canister certifiably skips
    // verification.
    let streamed_with_unverified_callbacks =
        matches!(response_body, Either::Left(_)) && validation_info.is_none();

    let status_code = match StatusCode::from_u16(agent_response.status_code) {
        Ok(status_code) => status_code,
        Err(e) => {
            return HttpGatewayResponse {
                canister_response: create_err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Invalid canister response status code: {}", e),
                ),
                metadata: HttpGatewayResponseMetadata {
                    upgraded_to_update_call: is_update_call,
                    response_verification_version,
                    streamed_with_unverified_callbacks: false,
                    streaming_callbacks: streaming_callbacks.clone(),
                    internal_error: Some(http::Error::from(e).into()),
                },
            }
        }
    };

    // If the request is not a range-request, but got range-response, clients obtain the full
    // asset via a streaming response, so the "Content-Range" and "Content-Length" headers of the
    // first chunk are not copied. A "Content-Length" header for the full asset is added below.
    let is_first_chunk_length_header = |name: &str| {
        !is_range_request
            && status_code == 206
            && (name.eq_ignore_ascii_case(http_header::CONTENT_RANGE.as_ref())
                || name.eq_ignore_ascii_case(http_header::CONTENT_LENGTH.as_ref()))
    };

    let mut response_builder = Response::builder().status(status_code);
    match &validation_info {
        // if there is no validation info, that means we've skipped verification,
        // this should only happen for raw domains, if the request was upgraded to an update call,
        // or for streamed bodies that are not verified: no size limit for verified streamed
        // bodies is set, or they are too long to be verified.
        None => {
            for HeaderField(name, value) in &agent_response.headers {
                if !is_first_chunk_length_header(name) {
                    response_builder = response_builder.header(name.as_ref(), value.as_ref());
                }
            }
        }

        Some(validation_info) => {
            if validation_info.verification_version < 2 {
                // status codes are not certified in v1, reject known dangerous status codes:
                // redirects, and 410, which browsers keep cached indefinitely unless a header,
                // which is not certified either, says otherwise
                if (300..400).contains(&agent_response.status_code)
                    || agent_response.status_code == StatusCode::GONE.as_u16()
                {
                    return HttpGatewayResponse {
                        canister_response: create_err_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Response verification v1 does not allow redirects or 410 responses",
                        ),
                        metadata: HttpGatewayResponseMetadata {
                            upgraded_to_update_call: is_update_call,
                            response_verification_version,
                            streamed_with_unverified_callbacks: false,
                            streaming_callbacks: streaming_callbacks.clone(),
                            internal_error: None,
                        },
                    };
                }

                // headers are also not certified in v1, filter known dangerous headers
                for HeaderField(name, value) in &agent_response.headers {
                    if !is_v1_denied_header(name) {
                        response_builder = response_builder.header(name.as_ref(), value.as_ref());
                    }
                }
            } else {
                match &validation_info.response {
                    // if there is no response, the canister has decided to certifiably skip verification,
                    // assume the developer knows what they're doing and return the response as-is
                    None => {
                        for HeaderField(name, value) in &agent_response.headers {
                            if !is_first_chunk_length_header(name) {
                                response_builder =
                                    response_builder.header(name.as_ref(), value.as_ref());
                            }
                        }
                    }
                    // if there is a response, the canister has decided to certify some (but not necessarily all) headers,
                    // return only the certified headers
                    Some(certified_http_response) => {
                        for (name, value) in &certified_http_response.headers {
                            if !is_first_chunk_length_header(name) {
                                response_builder = response_builder.header(name, value);
                            }
                        }
                    }
                }
            }
        }
    }

    let response_body: HttpGatewayResponseBody = if status_code == 206 && !is_range_request {
        // We got only the first chunk, add a correct content-length-header,
        // and turn the response into a streaming response.
        // Only a Content-Range header covered by the verification can be used for this:
        // one that is present, but not covered, gets an error of its own.
        let stream_response_body_and_length =
            match is_content_range_trusted(&agent_response.headers, validation_info.as_ref()) {
                Ok(true) => {
                    get_206_stream_response_body_and_total_length(
                        agent,
                        http_request,
                        canister_id,
                        &get_206_trusted_headers(&agent_response.headers, validation_info.as_ref()),
                        response_body,
                        skip_verification,
                        min_verification_version,
                    )
                    .await
                }
                Ok(false) => Err(AgentError::InvalidHttpResponse(
                    UNCERTIFIED_CONTENT_RANGE_ERROR.to_string(),
                )),
                Err(e) => Err(e),
            };
        let (stream_response_body, content_length) = match stream_response_body_and_length {
            Ok((stream_response_body, content_length)) => (stream_response_body, content_length),
            Err(e) => {
                return HttpGatewayResponse {
                    canister_response: create_err_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Failed to create streaming response: {}", e),
                    ),
                    metadata: HttpGatewayResponseMetadata {
                        upgraded_to_update_call: is_update_call,
                        response_verification_version,
                        streamed_with_unverified_callbacks: false,
                        streaming_callbacks: streaming_callbacks.clone(),
                        internal_error: Some(e.into()),
                    },
                }
            }
        };
        response_builder =
            response_builder.header(http_header::CONTENT_LENGTH, content_length.to_string());
        response_builder = response_builder.status(200);
        stream_response_body
    } else {
        response_body
    };

    let response = match response_builder.body(response_body) {
        Ok(response) => response,
        Err(e) => {
            return HttpGatewayResponse {
                canister_response: create_err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Failed to build response: {}", e),
                ),
                metadata: HttpGatewayResponseMetadata {
                    upgraded_to_update_call: is_update_call,
                    response_verification_version,
                    streamed_with_unverified_callbacks: false,
                    streaming_callbacks: streaming_callbacks.clone(),
                    internal_error: Some(e.into()),
                },
            }
        }
    };

    HttpGatewayResponse {
        canister_response: response,
        metadata: HttpGatewayResponseMetadata {
            upgraded_to_update_call: is_update_call,
            response_verification_version,
            streamed_with_unverified_callbacks,
            streaming_callbacks,
            internal_error: None,
        },
    }
}

fn handle_agent_error(error: &AgentError) -> CanisterResponse {
    match error {
        // Turn all `DestinationInvalid`s into 404
        AgentError::CertifiedReject {
            reject:
                RejectResponse {
                    reject_code: RejectCode::DestinationInvalid,
                    reject_message,
                    ..
                },
            ..
        } => create_err_response(
            StatusCode::NOT_FOUND,
            &format!("Not Found: {}", reject_message),
        ),

        // If the result is a Replica error, returns the 500 code and message. There is no information
        // leak here because a user could use `dfx` to get the same reply.
        AgentError::CertifiedReject { reject, .. } => create_err_response(
            StatusCode::BAD_GATEWAY,
            &format!(
                "Replica Error: reject code {:?}, message {}, error code {:?}",
                reject.reject_code, reject.reject_message, reject.error_code,
            ),
        ),

        AgentError::UncertifiedReject {
            reject:
                RejectResponse {
                    reject_code: RejectCode::DestinationInvalid,
                    reject_message,
                    ..
                },
            ..
        } => create_err_response(
            StatusCode::NOT_FOUND,
            &format!("Not Found: {}", reject_message),
        ),

        // If the result is a Replica error, returns the 500 code and message. There is no information
        // leak here because a user could use `dfx` to get the same reply.
        AgentError::UncertifiedReject { reject, .. } => create_err_response(
            StatusCode::BAD_GATEWAY,
            &format!(
                "Replica Error: reject code {:?}, message {}, error code {:?}",
                reject.reject_code, reject.reject_message, reject.error_code,
            ),
        ),

        AgentError::ResponseSizeExceededLimit() => create_err_response(
            StatusCode::INSUFFICIENT_STORAGE,
            "Response size exceeds limit",
        ),

        AgentError::HttpError(payload) => match StatusCode::from_u16(payload.status) {
            Ok(status) => create_err_response(status, &format!("{:?}", payload)),
            Err(_) => create_err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Received invalid status code {:?}", payload),
            ),
        },

        // Handle all other errors
        _ => create_err_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Internal Server Error: {:?}", error),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::Request;
    use ic_response_verification::MIN_VERIFICATION_VERSION;

    #[test]
    fn test_sent_accept_encoding() {
        // the lines of an Accept-Encoding header, and the lines that are sent for them
        let inputs: [(&[&str], &[&str]); 25] = [
            (&["gzip"], &["gzip, identity"]),
            (&["gzip, deflate,br"], &["gzip, deflate, br, identity"]),
            (&["*"], &["*, identity"]),
            (&["gzip, *;q=0.5"], &["gzip, *;q=0.5, identity"]),
            (&["gzip;q=0"], &["gzip;q=0, identity"]),
            (&["gzip", "br"], &["gzip, identity", "br, identity"]),
            // the coding is listed
            (&["gzip, identity"], &["gzip, identity"]),
            (&["IDENTITY"], &["IDENTITY"]),
            (
                &["gzip, identity;q=0.5"],
                &["gzip, identity;q=0.5, identity"],
            ),
            (&["gzip", "identity"], &["gzip, identity", "identity"]),
            // the coding is excluded
            (&["gzip, identity;q=0"], &["gzip, identity;q=0"]),
            (&["gzip, Identity ; Q=0.000"], &["gzip, Identity ; Q=0.000"]),
            (&["gzip, *;q=0"], &["gzip, *;q=0"]),
            (&["gzip, * ;q=0.0"], &["gzip, * ;q=0.0"]),
            // even if it is listed again with another weight
            (
                &["identity;q=0.5, identity;q=0"],
                &["identity;q=0.5, identity;q=0"],
            ),
            (&["identity, identity;q=0"], &["identity, identity;q=0"]),
            (&["*;q=0.5, gzip, *;q=0"], &["*;q=0.5, gzip, *;q=0"]),
            // by another line of the header
            (&["gzip", "*;q=0"], &["gzip", "*;q=0"]),
            (
                &["identity;q=0.5", "identity;q=0"],
                &["identity;q=0.5", "identity;q=0"],
            ),
            (&["identity;q=0", "gzip, br"], &["identity;q=0", "gzip, br"]),
            // a weight for the coding goes before the one for any other coding
            (
                &["*;q=0, identity;q=0.1"],
                &["*;q=0, identity;q=0.1, identity"],
            ),
            (&["*;q=0, identity"], &["*;q=0, identity"]),
            (
                &["*;q=0", "identity;q=0.1"],
                &["*;q=0, identity", "identity;q=0.1, identity"],
            ),
            (&["identity;q=0, *"], &["identity;q=0, *"]),
            // a weight that is not a number is ignored
            (&["gzip, *;q=none"], &["gzip, *;q=none, identity"]),
        ];
        for (values, expected) in inputs {
            let excludes_identity = excludes_identity_coding(values.iter().copied());
            let sent = values
                .iter()
                .map(|value| sent_accept_encoding(value, excludes_identity))
                .collect::<Vec<_>>();
            assert_eq!(sent, expected, "{values:?}");
        }
    }

    #[test]
    fn test_may_skip_certification() {
        use ic_http_certification::{DefaultCelBuilder, DefaultCelExpression};

        let headers = |headers: &[(&str, &str)]| {
            headers
                .iter()
                .map(|(name, value)| HeaderField(name.to_string().into(), value.to_string().into()))
                .collect::<Vec<_>>()
        };
        let skip = DefaultCelExpression::Skip.to_string();
        let full = DefaultCelBuilder::full_certification().build().to_string();
        // has a `no_request_certification` field
        let response_only = DefaultCelBuilder::response_only_certification()
            .build()
            .to_string();

        assert!(may_skip_certification(&headers(&[(
            "IC-CertificateExpression",
            &skip
        )])));
        assert!(may_skip_certification(&headers(&[
            ("Content-Type", "text/plain"),
            ("ic-certificateexpression", &skip),
        ])));
        for expr in [&full, &response_only] {
            assert!(
                !may_skip_certification(&headers(&[("IC-CertificateExpression", expr)])),
                "{expr}"
            );
        }
        // only in the expression header
        assert!(!may_skip_certification(&headers(&[("X-Note", &skip)])));
        assert!(!may_skip_certification(&[]));
    }

    #[test]
    fn test_convert_request() {
        let request = Request::builder()
            .uri("http://example.com/foo/bar/baz?q=hello+world&t=1")
            .header("Accept", "text/html")
            .header("Accept-Encoding", "gzip, deflate, br, zstd")
            .body(Bytes::from("body"))
            .unwrap();

        let http_request = convert_request(request).unwrap();

        assert_eq!(
            http_request,
            HttpRequest::get("/foo/bar/baz?q=hello+world&t=1")
                .with_headers(vec![
                    ("accept".to_string(), "text/html".to_string()),
                    (
                        "accept-encoding".to_string(),
                        "gzip, deflate, br, zstd".to_string()
                    ),
                ])
                .with_body(b"body".to_vec())
                .build()
        );
    }

    #[tokio::test]
    async fn test_invalid_header_value_is_not_echoed() {
        let request = Request::builder()
            .uri("/")
            .header("Cookie", "session=s3cr3t; x=caf\u{e9}".as_bytes())
            .body(Bytes::new())
            .unwrap();

        let error = convert_request(request.clone()).unwrap_err();
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(text.contains("cookie"), "{text}");
            assert!(!text.contains("s3cr3t") && !text.contains("caf"), "{text}");
        }

        let agent = Agent::builder()
            .with_url("http://localhost")
            .build()
            .unwrap();
        let response = process_request(
            &agent,
            request,
            Principal::anonymous(),
            false,
            None,
            None,
            MIN_VERIFICATION_VERSION,
        )
        .await;
        assert_eq!(response.canister_response.status(), StatusCode::BAD_REQUEST);
        let body = response
            .canister_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("cookie"), "{body}");
        assert!(!body.contains("s3cr3t") && !body.contains("caf"), "{body}");
    }

    #[tokio::test]
    async fn test_agent_error_response_is_plain_text() {
        let html = "<html><script>alert(1)</script></html>";
        for (reject_code, status, prefix) in [
            (
                RejectCode::DestinationInvalid,
                StatusCode::NOT_FOUND,
                "Not Found: ",
            ),
            (
                RejectCode::CanisterError,
                StatusCode::BAD_GATEWAY,
                "Replica Error: ",
            ),
        ] {
            let reject = RejectResponse {
                reject_code,
                reject_message: html.to_string(),
                error_code: None,
            };
            for error in [
                AgentError::UncertifiedReject {
                    reject: reject.clone(),
                    operation: None,
                },
                AgentError::CertifiedReject {
                    reject: reject.clone(),
                    operation: None,
                },
            ] {
                let response = handle_agent_error(&error);
                assert_eq!(response.status(), status);
                assert_eq!(
                    response.headers()[http_header::CONTENT_TYPE],
                    "text/plain; charset=utf-8"
                );
                assert_eq!(
                    response.headers()[http_header::X_CONTENT_TYPE_OPTIONS],
                    "nosniff"
                );
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert!(body.starts_with(prefix.as_bytes()));
            }
        }
    }

    mod streaming {
        use super::*;
        use crate::test_utils::{
            cbor_query_reply, certified_call_reply, no_metadata_read_state_reply,
            read_state_reply_for, TestCertifier,
        };
        use crate::MAX_STREAMING_TOKEN_DECODING_COST;
        use candid::{Decode, Encode, Func};
        use ic_agent::agent::{Envelope, EnvelopeContent, HttpService};
        use ic_http_certification::{DefaultCelBuilder, DefaultCelExpression};
        use ic_utils::interfaces::http_request::{
            CallbackStrategy, HttpRequestStreamingCallback, HttpResponse as AgentResponse,
            StreamingCallbackHttpResponse,
        };
        use std::future::Future;
        use std::marker::PhantomData;
        use std::pin::Pin;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        const CALLBACK_METHOD: &str = "http_request_streaming_callback";
        const INITIAL_BODY: &[u8] = b"uncertified";
        const CHUNK: &[u8] = b"chunk";

        /// A replica that answers every query without signing it: `http_request` with a small
        /// response that uses a callback streaming strategy (if `streaming` is set), and the
        /// callback with `CHUNK` and a new token for the first `callbacks_with_token` calls.
        ///
        /// If `upgrade` is set, the response to `http_request` asks for an upgrade to an update
        /// call, which the replica answers with the same response, with a certificate.
        ///
        /// If `large_token_at` is set, the token of the response (`Some(0)`: the reply to the
        /// update call if `upgrade` is set, otherwise to `http_request`) or of the reply to that
        /// callback is too large to be decoded.
        #[derive(Debug)]
        struct MockReplica {
            callback_principal: Principal,
            callbacks_with_token: usize,
            callback_calls: AtomicUsize,
            status_code: u16,
            headers: Vec<(String, String)>,
            streaming: bool,
            upgrade: bool,
            update_calls: AtomicUsize,
            large_token_at: Option<usize>,
        }

        fn large_token() -> String {
            "x".repeat(MAX_STREAMING_TOKEN_DECODING_COST)
        }

        impl MockReplica {
            fn http_response(&self, upgrade: Option<bool>) -> Vec<u8> {
                Encode!(
                    &AgentResponse::<String, HttpRequestStreamingCallback<String>> {
                        status_code: self.status_code,
                        headers: self
                            .headers
                            .iter()
                            .map(|(name, value)| HeaderField(
                                name.clone().into(),
                                value.clone().into()
                            ))
                            .collect(),
                        body: INITIAL_BODY.to_vec(),
                        streaming_strategy: self.streaming.then(|| {
                            StreamingStrategy::Callback(CallbackStrategy {
                                callback: HttpRequestStreamingCallback(
                                    Func {
                                        principal: self.callback_principal,
                                        method: CALLBACK_METHOD.to_string(),
                                    },
                                    PhantomData,
                                ),
                                token: if self.large_token_at == Some(0) && upgrade != Some(true) {
                                    large_token()
                                } else {
                                    "0".to_string()
                                },
                            })
                        }),
                        upgrade,
                    }
                )
                .unwrap()
            }

            /// Answers an update call to `http_request_update` with a certified reply.
            fn update_reply(&self, body: &[u8]) -> Vec<u8> {
                self.update_calls.fetch_add(1, Ordering::SeqCst);
                certified_call_reply(body, &self.http_response(None))
            }

            fn reply(&self, url: &str, body: &[u8]) -> Vec<u8> {
                assert!(url.ends_with("/query"), "unexpected request to {url}");
                let envelope: Envelope = serde_cbor::from_slice(body).unwrap();
                let EnvelopeContent::Query {
                    method_name, arg, ..
                } = envelope.content.as_ref()
                else {
                    panic!("unexpected content of a request to {url}");
                };

                if method_name == CALLBACK_METHOD {
                    let calls = self.callback_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    // Each callback is given the token of the reply before it: that of the
                    // response first, then that of the callback before it.
                    let token = Decode!(arg, String).unwrap();
                    assert_eq!(token, (calls - 1).to_string(), "token of callback {calls}");
                    Encode!(&StreamingCallbackHttpResponse::<String> {
                        body: CHUNK.to_vec(),
                        token: (calls <= self.callbacks_with_token).then(|| {
                            if self.large_token_at == Some(calls) {
                                large_token()
                            } else {
                                calls.to_string()
                            }
                        }),
                    })
                    .unwrap()
                } else {
                    self.http_response(self.upgrade.then_some(true))
                }
            }
        }

        impl HttpService for MockReplica {
            fn call<'a, 'async_trait>(
                &'a self,
                req: &'a (dyn Fn() -> Result<http::Request<Bytes>, AgentError> + Send + Sync),
                _max_retries: usize,
                _size_limit: Option<usize>,
            ) -> Pin<
                Box<
                    dyn Future<Output = Result<http::Response<Bytes>, AgentError>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'a: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    let request = req()?;
                    if request.uri().path().ends_with("/read_state") {
                        let reply = read_state_reply_for(
                            request.uri().path(),
                            no_metadata_read_state_reply,
                        );
                        return Ok(http::Response::new(Bytes::from(reply)));
                    }
                    if request.uri().path().ends_with("/call") {
                        let reply = self.update_reply(request.body());
                        return Ok(http::Response::new(Bytes::from(reply)));
                    }
                    let arg = self.reply(&request.uri().to_string(), request.body());
                    Ok(http::Response::new(Bytes::from(cbor_query_reply(&arg))))
                })
            }
        }

        /// The whole body that `MockReplica` streams for `callbacks_with_token`.
        fn streamed_body(callbacks_with_token: usize) -> Vec<u8> {
            [INITIAL_BODY, &CHUNK.repeat(callbacks_with_token + 1)].concat()
        }

        async fn request_streamed_response(
            callback_principal: Principal,
            callbacks_with_token: usize,
            skip_verification: bool,
            max_verified_streamed_body_size: Option<usize>,
        ) -> (HttpGatewayResponse, Arc<MockReplica>) {
            request_streamed_response_with_callback_limit(
                callback_principal,
                callbacks_with_token,
                skip_verification,
                max_verified_streamed_body_size,
                None,
            )
            .await
        }

        async fn request_streamed_response_with_callback_limit(
            callback_principal: Principal,
            callbacks_with_token: usize,
            skip_verification: bool,
            max_verified_streamed_body_size: Option<usize>,
            max_verified_streamed_body_callbacks: Option<usize>,
        ) -> (HttpGatewayResponse, Arc<MockReplica>) {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let replica = Arc::new(MockReplica {
                callback_principal,
                callbacks_with_token,
                callback_calls: AtomicUsize::new(0),
                status_code: 302,
                headers: vec![("Location".to_string(), "https://evil.com".to_string())],
                streaming: true,
                upgrade: false,
                update_calls: AtomicUsize::new(0),
                large_token_at: None,
            });
            let response = send_request_with_callback_limit(
                &replica,
                canister_id,
                None,
                skip_verification,
                max_verified_streamed_body_size,
                max_verified_streamed_body_callbacks,
            )
            .await;
            (response, replica)
        }

        async fn send_request(
            replica: &Arc<MockReplica>,
            canister_id: Principal,
            root_key: Option<Vec<u8>>,
            skip_verification: bool,
            max_verified_streamed_body_size: Option<usize>,
        ) -> HttpGatewayResponse {
            send_request_with_callback_limit(
                replica,
                canister_id,
                root_key,
                skip_verification,
                max_verified_streamed_body_size,
                None,
            )
            .await
        }

        async fn send_request_with_callback_limit(
            replica: &Arc<MockReplica>,
            canister_id: Principal,
            root_key: Option<Vec<u8>>,
            skip_verification: bool,
            max_verified_streamed_body_size: Option<usize>,
            max_verified_streamed_body_callbacks: Option<usize>,
        ) -> HttpGatewayResponse {
            let agent = Agent::builder()
                .with_url("http://localhost")
                .with_arc_http_middleware(replica.clone())
                .with_verify_query_signatures(false)
                .build()
                .unwrap();
            if let Some(root_key) = root_key {
                agent.set_root_key(root_key);
            }
            let request = Request::builder().uri("/").body(Bytes::new()).unwrap();

            process_request(
                &agent,
                request,
                canister_id,
                skip_verification,
                max_verified_streamed_body_size,
                max_verified_streamed_body_callbacks,
                MIN_VERIFICATION_VERSION,
            )
            .await
        }

        /// Requests, with verification, a streamed response whose headers are certified with
        /// `certify` for a response with `certified_body`.
        async fn request_certified_streamed_response(
            callbacks_with_token: usize,
            certified_body: &[u8],
            max_verified_streamed_body_size: Option<usize>,
            certify: impl FnOnce(&TestCertifier, &HttpRequest, &mut HttpResponse),
        ) -> (HttpGatewayResponse, usize) {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/").build();
            let mut response = HttpResponse::builder()
                .with_status_code(StatusCode::OK)
                .with_body(certified_body)
                .build();
            certify(&certifier, &request, &mut response);

            let replica = Arc::new(MockReplica {
                callback_principal: canister_id,
                callbacks_with_token,
                callback_calls: AtomicUsize::new(0),
                status_code: 200,
                headers: response.headers().to_vec(),
                streaming: true,
                upgrade: false,
                update_calls: AtomicUsize::new(0),
                large_token_at: None,
            });
            let response = send_request(
                &replica,
                canister_id,
                Some(certifier.root_key()),
                false,
                max_verified_streamed_body_size,
            )
            .await;
            (response, replica.callback_calls.load(Ordering::SeqCst))
        }

        fn certify(version: u16) -> impl FnOnce(&TestCertifier, &HttpRequest, &mut HttpResponse) {
            move |certifier, request, response| {
                if version == 1 {
                    certifier.certify_v1("/", response);
                } else {
                    let cel_expr = DefaultCelBuilder::full_certification().build();
                    certifier.certify_v2(request, response, &DefaultCelExpression::Full(cel_expr));
                }
            }
        }

        async fn collect_body(response: HttpGatewayResponse) -> Vec<u8> {
            response
                .canister_response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec()
        }

        /// Reads the body of `response` until it ends or fails, and returns what was read, and the
        /// error if it failed.
        async fn read_body(response: HttpGatewayResponse) -> (Vec<u8>, Option<String>) {
            let mut body = response.canister_response.into_body();
            let mut data = vec![];
            while let Some(frame) = body.frame().await {
                match frame {
                    Ok(frame) => data.extend_from_slice(&frame.into_data().unwrap()),
                    Err(e) => return (data, Some(e.to_string())),
                }
            }
            (data, None)
        }

        fn assert_rejected(response: &HttpGatewayResponse) {
            assert_eq!(
                response.canister_response.status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
            // only the gateway's own error headers, none from the canister
            let headers = response.canister_response.headers();
            assert_eq!(headers.len(), 2);
            assert_eq!(
                headers[http_header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
            assert_eq!(headers[http_header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert!(response.metadata.internal_error.is_some());
            assert_eq!(response.metadata.response_verification_version, None);
            assert!(!response.metadata.streamed_with_unverified_callbacks);
        }

        /// Asserts that `response` has a body streamed with unverified callbacks, with the
        /// canister's `status`.
        fn assert_streamed_unverified(response: &HttpGatewayResponse, status: StatusCode) {
            assert_eq!(response.canister_response.status(), status);
            assert!(response.metadata.internal_error.is_none());
            assert_eq!(response.metadata.response_verification_version, None);
            assert!(response.metadata.streamed_with_unverified_callbacks);
            assert!(matches!(response.canister_response.body(), Either::Left(_)));
        }

        #[tokio::test]
        async fn should_stream_unverified_body_without_size_limit() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            let (response, replica) = request_streamed_response(canister_id, 5, false, None).await;

            assert_streamed_unverified(&response, StatusCode::FOUND);
            // nothing is collected before the body is streamed
            assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 0);
            assert_eq!(collect_body(response).await, streamed_body(5));
        }

        #[tokio::test]
        async fn should_stream_unverified_body_too_long_to_be_verified() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let max_size = INITIAL_BODY.len() + 3 * CHUNK.len();

            let (response, replica) =
                request_streamed_response(canister_id, 5, false, Some(max_size)).await;

            // with the canister's uncertified status code and headers
            assert_streamed_unverified(&response, StatusCode::FOUND);
            assert_eq!(
                response.canister_response.headers()[http_header::LOCATION],
                "https://evil.com"
            );
            // collected until it exceeds the limit, then the rest is streamed
            assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 4);
            assert_eq!(collect_body(response).await, streamed_body(5));
        }

        #[tokio::test]
        async fn should_count_streaming_callbacks() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let max_size = INITIAL_BODY.len() + 3 * CHUNK.len();

            // (size limit, callbacks made when the response is returned, once its body is read)
            let cases = [
                // nothing is collected, all the callbacks stream the body
                (None, 0, 6),
                // collected until it exceeds the limit, then the rest is streamed
                (Some(max_size), 4, 6),
                // collected in full
                (Some(usize::MAX), 6, 6),
            ];
            for (max_size, collected, total) in cases {
                let (response, replica) =
                    request_streamed_response(canister_id, 5, true, max_size).await;
                let callbacks = response.metadata.streaming_callbacks.clone();

                assert_eq!(callbacks.get(), collected, "{max_size:?}");
                assert_eq!(collect_body(response).await, streamed_body(5));
                assert_eq!(callbacks.get(), total, "{max_size:?}");
                assert_eq!(replica.callback_calls.load(Ordering::SeqCst), total);
            }
        }

        #[tokio::test]
        async fn should_verify_streamed_body_within_size_limit() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let max_size = streamed_body(2).len();

            // the replica does not certify its response
            let (response, replica) =
                request_streamed_response(canister_id, 2, false, Some(max_size)).await;

            assert_rejected(&response);
            assert_matches::assert_matches!(
                &response.metadata.internal_error,
                Some(HttpGatewayError::ResponseVerificationError(_))
            );
            assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 3);
        }

        #[tokio::test]
        async fn should_verify_streamed_body_within_callback_limit() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            // the body ends with the 3rd callback, the last one allowed, and the replica does not
            // certify its response
            let (response, replica) = request_streamed_response_with_callback_limit(
                canister_id,
                2,
                false,
                Some(usize::MAX),
                Some(3),
            )
            .await;

            assert_rejected(&response);
            assert_matches::assert_matches!(
                &response.metadata.internal_error,
                Some(HttpGatewayError::ResponseVerificationError(_))
            );
            assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 3);
        }

        #[tokio::test]
        async fn should_stream_unverified_body_that_does_not_end_within_callback_limit() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            // (size limit, callback limit, callbacks made when the response is returned)
            let cases = [
                // within the size limit, but the body ends with the 6th callback: collected until
                // the callback limit, then the rest is streamed
                (Some(usize::MAX), 0, 0),
                (Some(usize::MAX), 2, 2),
                // over the size limit first, with the first callback
                (Some(INITIAL_BODY.len()), 4, 1),
                // nothing is collected without a size limit
                (None, 2, 0),
            ];
            for (max_size, max_callbacks, collected) in cases {
                let (response, replica) = request_streamed_response_with_callback_limit(
                    canister_id,
                    5,
                    false,
                    max_size,
                    Some(max_callbacks),
                )
                .await;
                let case = format!("{max_size:?}, {max_callbacks}");

                assert_streamed_unverified(&response, StatusCode::FOUND);
                assert_eq!(
                    replica.callback_calls.load(Ordering::SeqCst),
                    collected,
                    "{case}"
                );
                assert_eq!(
                    response.metadata.streaming_callbacks.get(),
                    collected,
                    "{case}"
                );
                assert_eq!(collect_body(response).await, streamed_body(5), "{case}");
                assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 6, "{case}");
            }
        }

        /// Requests a response that is upgraded to an update call, whose certified reply streams
        /// its body with callbacks if `streaming` is set.
        async fn request_upgraded_response(
            streaming: bool,
            skip_verification: bool,
            max_verified_streamed_body_size: Option<usize>,
        ) -> (HttpGatewayResponse, Arc<MockReplica>) {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let replica = Arc::new(MockReplica {
                callback_principal: canister_id,
                callbacks_with_token: 2,
                callback_calls: AtomicUsize::new(0),
                status_code: 200,
                headers: vec![],
                streaming,
                upgrade: true,
                update_calls: AtomicUsize::new(0),
                large_token_at: None,
            });
            let root_key = TestCertifier::new(canister_id).root_key();
            let response = send_request(
                &replica,
                canister_id,
                Some(root_key),
                skip_verification,
                max_verified_streamed_body_size,
            )
            .await;
            (response, replica)
        }

        #[tokio::test]
        async fn should_stream_unverified_update_response() {
            for skip_verification in [false, true] {
                for max_size in [None, Some(INITIAL_BODY.len()), Some(usize::MAX)] {
                    let (response, replica) =
                        request_upgraded_response(true, skip_verification, max_size).await;

                    assert_streamed_unverified(&response, StatusCode::OK);
                    assert!(response.metadata.upgraded_to_update_call);
                    assert_eq!(replica.update_calls.load(Ordering::SeqCst), 1);
                    // nothing is collected before the body is streamed, whatever the limit
                    assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 0);
                    let callbacks = response.metadata.streaming_callbacks.clone();
                    assert_eq!(callbacks.get(), 0);
                    assert_eq!(collect_body(response).await, streamed_body(2));
                    assert_eq!(callbacks.get(), 3);
                }
            }
        }

        #[tokio::test]
        async fn should_serve_update_response_without_streaming_strategy_with_size_limit() {
            let (response, replica) = request_upgraded_response(false, false, Some(0)).await;

            assert_eq!(response.canister_response.status(), StatusCode::OK);
            assert!(response.metadata.upgraded_to_update_call);
            assert!(response.metadata.internal_error.is_none());
            assert_eq!(replica.update_calls.load(Ordering::SeqCst), 1);
            assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 0);
            assert!(!response.metadata.streamed_with_unverified_callbacks);
            assert!(matches!(
                response.canister_response.body(),
                Either::Right(_)
            ));
            assert_eq!(collect_body(response).await, INITIAL_BODY);
        }

        #[tokio::test]
        async fn should_limit_number_of_callbacks_without_size_limit() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            let (response, replica) =
                request_streamed_response(canister_id, usize::MAX, false, None).await;
            let (body, error) = read_body(response).await;

            assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 1000);
            // cut short, but it fails rather than ending as if it were complete
            assert_eq!(body, streamed_body(999));
            assert_matches::assert_matches!(
                error,
                Some(e) if e.contains("does not end within 1000 callbacks")
            );
        }

        #[tokio::test]
        async fn should_limit_number_of_callbacks_across_collection_and_streaming() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            // the body is collected with 10 callbacks, then the rest is streamed
            let collected_size = INITIAL_BODY.len() + 9 * CHUNK.len();

            for skip_verification in [false, true] {
                let (response, replica) = request_streamed_response(
                    canister_id,
                    usize::MAX,
                    skip_verification,
                    Some(collected_size),
                )
                .await;
                let (body, error) = read_body(response).await;

                assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 1000);
                // cut short, but it fails rather than ending as if it were complete
                assert_eq!(body, streamed_body(999));
                assert_matches::assert_matches!(
                    error,
                    Some(e) if e.contains("does not end within 1000 callbacks")
                );
            }
        }

        #[tokio::test]
        async fn should_reject_streaming_callback_for_206_response() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            for skip_verification in [false, true] {
                for max_size in [None, Some(usize::MAX)] {
                    let replica = Arc::new(MockReplica {
                        callback_principal: canister_id,
                        callbacks_with_token: 2,
                        callback_calls: AtomicUsize::new(0),
                        status_code: 206,
                        headers: vec![("Content-Range".to_string(), "bytes 0-10/100".to_string())],
                        streaming: true,
                        upgrade: false,
                        update_calls: AtomicUsize::new(0),
                        large_token_at: None,
                    });
                    let response =
                        send_request(&replica, canister_id, None, skip_verification, max_size)
                            .await;

                    assert_rejected(&response);
                    assert_matches::assert_matches!(
                        &response.metadata.internal_error,
                        Some(e) if e.to_string().contains("unexpected StreamingStrategy")
                    );
                    assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 0);
                }
            }
        }

        /// A replica answering with `large_token_at` set, and, if `upgrade` is set, asking for an
        /// upgrade to an update call.
        fn replica_with_large_token(
            canister_id: Principal,
            upgrade: bool,
            large_token_at: usize,
        ) -> Arc<MockReplica> {
            Arc::new(MockReplica {
                callback_principal: canister_id,
                callbacks_with_token: 2,
                callback_calls: AtomicUsize::new(0),
                status_code: 200,
                headers: vec![],
                streaming: true,
                upgrade,
                update_calls: AtomicUsize::new(0),
                large_token_at: Some(large_token_at),
            })
        }

        /// Whether the debug output of an error, which, unlike its message, includes the cause of a
        /// decoding error, says that a token is too large.
        fn is_token_too_large(error: &str) -> bool {
            error.contains("Skipping cost exceeds the limit")
        }

        #[tokio::test]
        async fn should_reject_response_with_too_large_token() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let root_key = TestCertifier::new(canister_id).root_key();

            for upgrade in [false, true] {
                for skip_verification in [false, true] {
                    for max_size in [None, Some(usize::MAX)] {
                        let replica = replica_with_large_token(canister_id, upgrade, 0);
                        let response = send_request(
                            &replica,
                            canister_id,
                            Some(root_key.clone()),
                            skip_verification,
                            max_size,
                        )
                        .await;

                        assert_rejected(&response);
                        assert_eq!(response.metadata.upgraded_to_update_call, upgrade);
                        assert_matches::assert_matches!(
                            &response.metadata.internal_error,
                            Some(e) if is_token_too_large(&format!("{e:?}"))
                        );
                        assert_eq!(
                            replica.update_calls.load(Ordering::SeqCst),
                            usize::from(upgrade)
                        );
                        assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 0);
                    }
                }
            }
        }

        #[tokio::test]
        async fn should_fail_streamed_body_with_too_large_token() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            for skip_verification in [false, true] {
                let replica = replica_with_large_token(canister_id, false, 1);
                let response =
                    send_request(&replica, canister_id, None, skip_verification, None).await;

                assert_streamed_unverified(&response, StatusCode::OK);
                let mut body = response.canister_response.into_body();
                let initial_body = body.frame().await.unwrap().unwrap().into_data().unwrap();
                assert_eq!(initial_body, INITIAL_BODY);
                let error = body.frame().await.unwrap().unwrap_err();
                assert!(is_token_too_large(&format!("{error:?}")));
                assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        async fn should_reject_collected_body_with_too_large_token() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            for skip_verification in [false, true] {
                let replica = replica_with_large_token(canister_id, false, 2);
                let response = send_request(
                    &replica,
                    canister_id,
                    None,
                    skip_verification,
                    Some(usize::MAX),
                )
                .await;

                assert_rejected(&response);
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(e) if is_token_too_large(&format!("{e:?}"))
                );
                assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 2);
            }
        }

        #[tokio::test]
        async fn should_reject_streaming_callback_to_another_canister() {
            let other_canister_id = Principal::from_slice(&[5, 6, 7, 8]);

            for skip_verification in [false, true] {
                for max_size in [None, Some(usize::MAX)] {
                    let (response, replica) = request_streamed_response(
                        other_canister_id,
                        usize::MAX,
                        skip_verification,
                        max_size,
                    )
                    .await;

                    assert_rejected(&response);
                    assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 0);
                }
            }
        }

        #[tokio::test]
        async fn should_reject_streamed_response_with_ambiguous_certificate_expression() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let root_key = TestCertifier::new(canister_id).root_key();
            let expression = |value: &str| {
                (
                    CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(),
                    value.to_string(),
                )
            };
            // several headers, or one that the response would be returned without
            let ambiguous_headers = [
                vec![expression("first"), expression("second")],
                vec![
                    expression("only"),
                    (
                        "Connection".to_string(),
                        "close, ic-certificateexpression".to_string(),
                    ),
                ],
            ];
            for headers in ambiguous_headers {
                // the response to the query, and the reply of an update call
                for upgrade in [false, true] {
                    let new_replica = || {
                        Arc::new(MockReplica {
                            callback_principal: canister_id,
                            callbacks_with_token: 2,
                            callback_calls: AtomicUsize::new(0),
                            status_code: 200,
                            headers: headers.clone(),
                            streaming: true,
                            upgrade,
                            update_calls: AtomicUsize::new(0),
                            large_token_at: None,
                        })
                    };

                    let replica = new_replica();
                    let response =
                        send_request(&replica, canister_id, Some(root_key.clone()), false, None)
                            .await;
                    assert_rejected(&response);
                    assert_eq!(response.metadata.upgraded_to_update_call, upgrade);
                    assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 0);

                    // nothing is checked if verification is skipped
                    let replica = new_replica();
                    let response =
                        send_request(&replica, canister_id, Some(root_key.clone()), true, None)
                            .await;
                    assert_streamed_unverified(&response, StatusCode::OK);
                }
            }
        }

        #[tokio::test]
        async fn should_fail_streamed_body_without_length_of_its_content_length() {
            // The body that the callbacks stream must have the length that the canister states
            // for it, like any other streamed body.
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let total = streamed_body(2).len();
            for (length, is_ok) in [(total, true), (total + 1, false), (total - 1, false)] {
                let replica = Arc::new(MockReplica {
                    callback_principal: canister_id,
                    callbacks_with_token: 2,
                    callback_calls: AtomicUsize::new(0),
                    status_code: 200,
                    headers: vec![("Content-Length".to_string(), length.to_string())],
                    streaming: true,
                    upgrade: false,
                    update_calls: AtomicUsize::new(0),
                    large_token_at: None,
                });
                let response = send_request(&replica, canister_id, None, true, None).await;
                assert_eq!(
                    response.canister_response.headers()[http_header::CONTENT_LENGTH],
                    length.to_string()
                );
                let body = response.canister_response.into_body().collect().await;
                assert_eq!(body.is_ok(), is_ok, "{length}");
                if let Ok(body) = body {
                    assert_eq!(body.to_bytes(), streamed_body(2));
                }
                assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 3);
            }
        }

        #[tokio::test]
        async fn should_stream_unverified_body_if_verification_is_skipped() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            let (response, _) =
                request_streamed_response(canister_id, 5, true, Some(INITIAL_BODY.len())).await;

            assert_streamed_unverified(&response, StatusCode::FOUND);
            assert_eq!(collect_body(response).await, streamed_body(5));
        }

        #[tokio::test]
        async fn should_serve_certified_streamed_body_within_size_limit() {
            let body = streamed_body(2);

            for version in [1, 2] {
                let (response, callback_calls) = request_certified_streamed_response(
                    2,
                    &body,
                    Some(body.len()),
                    certify(version),
                )
                .await;

                assert_eq!(
                    response.canister_response.status(),
                    StatusCode::OK,
                    "v{version}"
                );
                assert!(response.metadata.internal_error.is_none(), "v{version}");
                assert_eq!(
                    response.metadata.response_verification_version,
                    Some(version)
                );
                assert!(!response.metadata.streamed_with_unverified_callbacks);
                assert_eq!(callback_calls, 3);
                assert_eq!(collect_body(response).await, body);
            }
        }

        #[tokio::test]
        async fn should_stream_unverified_certified_body_too_long_to_be_verified() {
            let body = streamed_body(2);

            for version in [1, 2] {
                // Whether the whole body is certified, so its initial part fails verification, or
                // only its initial part is, a body that is longer than the limit is not verified
                for certified_body in [body.as_slice(), INITIAL_BODY] {
                    let (response, callback_calls) = request_certified_streamed_response(
                        2,
                        certified_body,
                        Some(INITIAL_BODY.len()),
                        certify(version),
                    )
                    .await;

                    assert_streamed_unverified(&response, StatusCode::OK);
                    assert_eq!(callback_calls, 1);
                    assert_eq!(collect_body(response).await, body);
                }
            }
        }

        #[tokio::test]
        async fn should_reject_streamed_body_that_does_not_end_within_callback_limit() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            for skip_verification in [false, true] {
                // The body stays within the size limit, but does not end within 1000 callbacks,
                // so no callbacks would be left to stream the rest of it
                let (response, replica) = request_streamed_response(
                    canister_id,
                    usize::MAX,
                    skip_verification,
                    Some(usize::MAX),
                )
                .await;

                assert_rejected(&response);
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(e) if e.to_string().contains("does not end within 1000 callbacks")
                );
                assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 1000);
                assert_eq!(response.metadata.streaming_callbacks.get(), 1000);
            }
        }

        #[tokio::test]
        async fn should_serve_streamed_body_that_ends_with_last_callback() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let collected_size = INITIAL_BODY.len() + 9 * CHUNK.len();

            // Streamed without collecting it, collected in part, or in full
            for max_size in [None, Some(collected_size), Some(usize::MAX)] {
                // the 1000th callback ends the body
                let (response, replica) =
                    request_streamed_response(canister_id, 999, true, max_size).await;

                assert_eq!(
                    response.canister_response.status(),
                    StatusCode::FOUND,
                    "{max_size:?}"
                );
                assert!(response.metadata.internal_error.is_none(), "{max_size:?}");
                let (body, error) = read_body(response).await;
                assert_eq!(error, None, "{max_size:?}");
                assert_eq!(body, streamed_body(999), "{max_size:?}");
                assert_eq!(replica.callback_calls.load(Ordering::SeqCst), 1000);
            }
        }

        #[tokio::test]
        async fn should_stream_unverified_body_claiming_uncertified_skip() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            for max_size in [None, Some(INITIAL_BODY.len())] {
                // The replica claims a skip of verification, but has no certificate for it
                let replica = Arc::new(MockReplica {
                    callback_principal: canister_id,
                    callbacks_with_token: 2,
                    callback_calls: AtomicUsize::new(0),
                    status_code: 200,
                    headers: vec![(
                        CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(),
                        DefaultCelExpression::Skip.to_string(),
                    )],
                    streaming: true,
                    upgrade: false,
                    update_calls: AtomicUsize::new(0),
                    large_token_at: None,
                });
                let root_key = TestCertifier::new(canister_id).root_key();
                let response =
                    send_request(&replica, canister_id, Some(root_key), false, max_size).await;

                assert_streamed_unverified(&response, StatusCode::OK);
                assert_eq!(collect_body(response).await, streamed_body(2));
            }
        }

        #[tokio::test]
        async fn should_stream_body_if_certification_is_skipped() {
            for max_size in [None, Some(INITIAL_BODY.len())] {
                let (response, _) = request_certified_streamed_response(
                    5,
                    INITIAL_BODY,
                    max_size,
                    |certifier, request, response| {
                        certifier.certify_v2(request, response, &DefaultCelExpression::Skip)
                    },
                )
                .await;

                assert_eq!(response.canister_response.status(), StatusCode::OK);
                assert!(response.metadata.internal_error.is_none());
                assert_eq!(response.metadata.response_verification_version, Some(2));
                assert!(!response.metadata.streamed_with_unverified_callbacks);
                assert!(matches!(response.canister_response.body(), Either::Left(_)));
                assert_eq!(collect_body(response).await, streamed_body(5));
            }
        }
    }

    mod update_call {
        use super::*;
        use crate::test_utils::{
            encode_http_response, encode_upgrade_http_response, MockReplica, TestCertifier,
        };
        use candid::{Decode, Deserialize};
        use ic_agent::agent::{Envelope, EnvelopeContent};
        use ic_utils::{
            call::AsyncCall,
            interfaces::http_request::{HttpRequestStreamingCallbackAny, Token},
        };
        use std::sync::{Arc, Mutex};

        /// The argument of `http_request_update`, as a canister decodes it.
        #[derive(CandidType, Deserialize)]
        struct CanisterUpdateRequest {
            method: String,
            url: String,
            headers: Vec<(String, String)>,
            body: Vec<u8>,
        }

        #[tokio::test]
        async fn should_encode_update_request_like_the_canister_interface() {
            const URL: &str = "/upload?name=a%20b&empty=";
            const BODY: &[u8] = &[0, 159, 146, 150, 255, 0];
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let response = HttpResponse::builder()
                .with_status_code(StatusCode::OK)
                .with_body(b"updated".to_vec())
                .build();
            let (upgrade_reply, update_reply) = (
                encode_upgrade_http_response(&response),
                encode_http_response(&response),
            );
            // the arguments of the update calls that the replica receives
            let update_args = Arc::new(Mutex::new(vec![]));
            let replica = {
                let update_args = update_args.clone();
                MockReplica::new(move |envelope| {
                    let envelope: Envelope = serde_cbor::from_slice(envelope).unwrap();
                    match envelope.content.as_ref() {
                        EnvelopeContent::Call {
                            method_name, arg, ..
                        } => {
                            assert_eq!(method_name, "http_request_update");
                            update_args.lock().unwrap().push(arg.clone());
                            update_reply.clone()
                        }
                        _ => upgrade_reply.clone(),
                    }
                })
            };
            let agent = replica.agent(certifier.root_key());
            let request = Request::builder()
                .method("POST")
                .uri(URL)
                .header("Accept-Encoding", "gzip")
                .header("Content-Type", "application/octet-stream")
                .header("x-request-id", "some-request-id")
                .body(Bytes::from_static(BODY))
                .unwrap();

            let response = process_request(
                &agent,
                request,
                canister_id,
                false,
                None,
                None,
                MIN_VERIFICATION_VERSION,
            )
            .await;

            assert!(response.metadata.upgraded_to_update_call);
            assert_eq!(response.canister_response.status(), StatusCode::OK);
            let body = response.canister_response.into_body().collect().await;
            assert_eq!(body.unwrap().to_bytes(), "updated");
            let sent_arg = update_args.lock().unwrap().pop().unwrap();
            let sent = Decode!(&sent_arg, CanisterUpdateRequest).unwrap();
            assert_eq!(sent.method, "POST");
            assert_eq!(sent.url, URL);
            assert_eq!(sent.body, BODY);
            let mut headers = sent.headers.clone();
            headers.sort();
            let expected_headers = [
                ("accept-encoding", "gzip, identity"),
                ("content-type", "application/octet-stream"),
            ]
            .map(|(name, value)| (name.to_string(), value.to_string()));
            assert_eq!(headers, expected_headers);

            // The interface of the canister encodes the same request with the same bytes.
            HttpRequestCanister::create(&agent, canister_id)
                .http_request_update_custom::<_, Token, HttpRequestStreamingCallbackAny>(
                    &sent.method,
                    &sent.url,
                    sent.headers
                        .iter()
                        .map(|(name, value)| HeaderField(name.into(), value.into()))
                        .collect::<Vec<_>>()
                        .into_iter(),
                    &sent.body,
                )
                .call_and_wait()
                .await
                .unwrap();
            let mut update_args = update_args.lock().unwrap();
            assert_eq!(update_args.len(), 1);
            assert_eq!(update_args.pop().unwrap(), sent_arg);
        }
    }

    mod stitching {
        use super::*;
        use crate::test_utils::{
            encode_http_response, encode_upgrade_http_response, MockReplica, TestCertifier,
        };
        use ic_http_certification::{
            DefaultCelBuilder, DefaultCelExpression, DefaultResponseCertification,
        };
        use std::sync::{Arc, Mutex};

        /// How the first chunk that the replica returns is certified.
        enum Certification {
            None,
            V1,
            V2(DefaultResponseCertification<'static>),
            V2Skip,
        }

        /// Requests an asset of 6 bytes from a replica that answers with 206 responses of 3 bytes.
        /// The first chunk claims `content_range`, or has no Content-Range header if it is empty,
        /// and is certified with `certification`, the second chunk certifies its Content-Range
        /// header. If `upgrade` is set, the replica returns the first chunk in reply to an update
        /// call.
        async fn request_asset(
            content_range: &str,
            certification: Certification,
            skip_verification: bool,
            upgrade: bool,
        ) -> HttpGatewayResponse {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/some_file").build();
            let chunk = |content_range: &str, body: Vec<u8>| {
                let mut headers = vec![("Content-Length".to_string(), body.len().to_string())];
                if !content_range.is_empty() {
                    headers.push(("Content-Range".to_string(), content_range.to_string()));
                }
                HttpResponse::builder()
                    .with_status_code(StatusCode::PARTIAL_CONTENT)
                    .with_headers(headers)
                    .with_body(body)
                    .build()
            };
            let certify_v2 = |response: &mut HttpResponse, response_certification| {
                let cel_expr = DefaultCelBuilder::response_only_certification()
                    .with_response_certification(response_certification)
                    .build();
                let cel_expr = DefaultCelExpression::ResponseOnly(cel_expr);
                certifier.certify_v2(&request, response, &cel_expr);
            };

            let mut first_chunk = chunk(content_range, vec![1, 2, 3]);
            match certification {
                Certification::None => {}
                Certification::V1 => certifier.certify_v1("/some_file", &mut first_chunk),
                Certification::V2(response_certification) => {
                    certify_v2(&mut first_chunk, response_certification)
                }
                Certification::V2Skip => {
                    certifier.certify_v2(&request, &mut first_chunk, &DefaultCelExpression::Skip)
                }
            }
            let mut second_chunk = chunk("bytes 3-5/6", vec![4, 5, 6]);
            certify_v2(
                &mut second_chunk,
                DefaultResponseCertification::certified_response_headers(vec!["content-range"]),
            );
            let (upgrade_chunk, first_chunk, second_chunk) = (
                encode_upgrade_http_response(&first_chunk),
                encode_http_response(&first_chunk),
                encode_http_response(&second_chunk),
            );
            let replica = MockReplica::new(move |request| {
                let is_second_chunk_query = request.windows(8).any(|w| w == b"bytes=3-");
                let is_update_call = request
                    .windows(b"http_request_update".len())
                    .any(|w| w == b"http_request_update");
                if is_second_chunk_query {
                    second_chunk.clone()
                } else if upgrade && !is_update_call {
                    upgrade_chunk.clone()
                } else {
                    first_chunk.clone()
                }
            });

            let agent = replica.agent(certifier.root_key());
            let request = Request::builder()
                .uri("/some_file")
                .body(Bytes::new())
                .unwrap();
            process_request(
                &agent,
                request,
                canister_id,
                skip_verification,
                None,
                None,
                MIN_VERIFICATION_VERSION,
            )
            .await
        }

        #[tokio::test]
        async fn should_stitch_chunks_with_certified_content_range_header() {
            let response = request_asset(
                "bytes 0-2/6",
                Certification::V2(DefaultResponseCertification::certified_response_headers(
                    vec!["content-range"],
                )),
                false,
                false,
            )
            .await;

            assert_eq!(response.canister_response.status(), StatusCode::OK);
            assert_eq!(
                response.canister_response.headers()[http_header::CONTENT_LENGTH],
                "6"
            );
            let body = response
                .canister_response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(body, Bytes::from_static(&[1, 2, 3, 4, 5, 6]));
        }

        #[tokio::test]
        async fn should_not_stitch_chunks_with_uncertified_content_range_header() {
            // The first chunk claims that it is the whole asset.
            let certifications = [
                // v1 certifies neither the status code nor the headers
                Certification::V1,
                Certification::V2Skip,
                Certification::V2(DefaultResponseCertification::certified_response_headers(
                    vec![],
                )),
                Certification::V2(DefaultResponseCertification::response_header_exclusions(
                    vec!["content-range"],
                )),
            ];
            for certification in certifications {
                let response = request_asset("bytes 0-2/3", certification, false, false).await;

                assert_eq!(
                    response.canister_response.status(),
                    StatusCode::INTERNAL_SERVER_ERROR
                );
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(HttpGatewayError::AgentError(e))
                        if matches!(
                            e.as_ref(),
                            AgentError::InvalidHttpResponse(msg)
                                if msg == UNCERTIFIED_CONTENT_RANGE_ERROR
                        )
                );
            }
        }

        #[tokio::test]
        async fn should_not_stitch_chunks_without_content_range_header() {
            // Whether verification is skipped, or the response certifies all of its headers, a
            // missing Content-Range header is not one that is not covered by verification
            let certifications = [
                (Certification::None, true),
                (
                    Certification::V2(DefaultResponseCertification::response_header_exclusions(
                        vec![],
                    )),
                    false,
                ),
            ];
            for (certification, skip_verification) in certifications {
                let response = request_asset("", certification, skip_verification, false).await;

                assert_eq!(
                    response.canister_response.status(),
                    StatusCode::INTERNAL_SERVER_ERROR
                );
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(HttpGatewayError::AgentError(e))
                        if matches!(
                            e.as_ref(),
                            AgentError::InvalidHttpResponse(msg)
                                if msg == "missing Content-Range header in 206 response"
                        )
                );
            }
        }

        /// Asserts that the response is the stitched asset, with a single Content-Length header
        /// for the whole asset and no Content-Range header.
        async fn assert_stitched_asset(response: HttpGatewayResponse, expected_body: &[u8]) {
            assert_eq!(response.canister_response.status(), StatusCode::OK);
            assert!(response.metadata.internal_error.is_none());
            // streamed, but not with callbacks
            assert!(matches!(response.canister_response.body(), Either::Left(_)));
            assert!(!response.metadata.streamed_with_unverified_callbacks);
            let callbacks = response.metadata.streaming_callbacks.clone();
            let headers = response.canister_response.headers();
            let content_lengths = headers
                .get_all(http_header::CONTENT_LENGTH)
                .iter()
                .collect::<Vec<_>>();
            assert_eq!(content_lengths, [&expected_body.len().to_string()]);
            assert!(headers.get(http_header::CONTENT_RANGE).is_none());
            let body = response
                .canister_response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(body, expected_body);
            // the further chunks are requested with `http_request`
            assert_eq!(callbacks.get(), 0);
        }

        #[tokio::test]
        async fn should_replace_length_headers_of_first_chunk_without_verification() {
            // (Content-Range of the first chunk, stitched body)
            let inputs: [(&str, &[u8]); 2] = [
                ("bytes 0-2/6", &[1, 2, 3, 4, 5, 6]),
                ("bytes 0-2/3", &[1, 2, 3]),
            ];
            for (content_range, expected_body) in inputs {
                let response = request_asset(content_range, Certification::None, true, false).await;

                assert_stitched_asset(response, expected_body).await;
            }
        }

        #[tokio::test]
        async fn should_not_fetch_rest_of_asset_for_head_request() {
            // The response to a HEAD request has the length of the whole asset, like the one to
            // a GET request, and no body.
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/some_file").build();
            let cel_expr = DefaultCelExpression::ResponseOnly(
                DefaultCelBuilder::response_only_certification()
                    .with_response_certification(
                        DefaultResponseCertification::certified_response_headers(vec![
                            "content-range",
                        ]),
                    )
                    .build(),
            );
            let mut chunk = HttpResponse::builder()
                .with_status_code(StatusCode::PARTIAL_CONTENT)
                .with_headers(vec![
                    ("Content-Range".to_string(), "bytes 0-2/6".to_string()),
                    ("Content-Length".to_string(), "3".to_string()),
                ])
                .with_body(vec![1, 2, 3])
                .build();
            certifier.certify_v2(&request, &mut chunk, &cel_expr);
            let reply = encode_http_response(&chunk);
            let replica = MockReplica::new(move |_| reply.clone());
            let agent = replica.agent(certifier.root_key());
            let request = Request::builder()
                .method("HEAD")
                .uri("/some_file")
                .body(Bytes::new())
                .unwrap();
            let response = process_request(
                &agent,
                request,
                canister_id,
                false,
                None,
                None,
                MIN_VERIFICATION_VERSION,
            )
            .await;
            assert!(response.metadata.internal_error.is_none());
            assert_eq!(response.metadata.response_verification_version, Some(2));
            let response = response.canister_response;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[http_header::CONTENT_LENGTH], "6");
            assert!(!response.headers().contains_key(http_header::CONTENT_RANGE));
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert!(body.is_empty());
            // the rest of the asset is not fetched for a HEAD request
            assert_eq!(replica.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn should_stitch_first_chunk_from_update_call_with_certified_continuation() {
            // Verification is enabled: the first chunk is certified by the update call, and the
            // continuation must certify its Content-Range header. Unlike a body that an update
            // call streams with callbacks, it is not marked as unverified.
            let response = request_asset("bytes 0-2/6", Certification::None, false, true).await;

            assert!(response.metadata.upgraded_to_update_call);
            assert_stitched_asset(response, &[1, 2, 3, 4, 5, 6]).await;
        }

        /// Requests, with the Accept-Encoding header `gzip` and an `x-request-id` header, an
        /// asset of 6 bytes from a replica that answers with 206 responses of 3 bytes that
        /// certify all their headers: the first chunk has the ETag `first_etag`, the second one
        /// `second_etag`. Returns the response and the queries that the replica receives.
        ///
        /// Both chunks also certify the request that they answer, which has no `x-request-id`
        /// header: the first chunk, a request with the Accept-Encoding header
        /// `certified_accept_encodings[0]`, the second chunk, a request with the Accept-Encoding
        /// header `certified_accept_encodings[1]` and the Range header of the chunk. A chunk is
        /// only verified if these are the headers that it is verified with.
        async fn request_asset_with_etags(
            first_etag: &str,
            second_etag: &str,
            certified_accept_encodings: [&str; 2],
        ) -> (HttpGatewayResponse, Arc<Mutex<Vec<Vec<u8>>>>) {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let cel_expr = DefaultCelExpression::Full(
                DefaultCelBuilder::full_certification()
                    .with_request_headers(vec!["accept-encoding", "range", "x-request-id"])
                    .with_response_certification(
                        DefaultResponseCertification::response_header_exclusions(vec![]),
                    )
                    .build(),
            );
            let chunk =
                |request_headers: &[(&str, &str)], content_range: &str, etag: &str, body| {
                    let request = HttpRequest::get("/some_file")
                        .with_headers(
                            request_headers
                                .iter()
                                .map(|(name, value)| (name.to_string(), value.to_string()))
                                .collect(),
                        )
                        .build();
                    let mut chunk = HttpResponse::builder()
                        .with_status_code(StatusCode::PARTIAL_CONTENT)
                        .with_headers(vec![
                            ("Content-Range".to_string(), content_range.to_string()),
                            ("ETag".to_string(), etag.to_string()),
                        ])
                        .with_body(body)
                        .build();
                    certifier.certify_v2(&request, &mut chunk, &cel_expr);
                    encode_http_response(&chunk)
                };
            let first_chunk = chunk(
                &[("accept-encoding", certified_accept_encodings[0])],
                "bytes 0-2/6",
                first_etag,
                vec![1, 2, 3],
            );
            let second_chunk = chunk(
                &[
                    ("accept-encoding", certified_accept_encodings[1]),
                    ("range", "bytes=3-"),
                ],
                "bytes 3-5/6",
                second_etag,
                vec![4, 5, 6],
            );
            let queries = Arc::new(Mutex::new(vec![]));
            let replica = {
                let queries = queries.clone();
                MockReplica::new(move |query| {
                    queries.lock().unwrap().push(query.to_vec());
                    if query.windows(8).any(|w| w == b"bytes=3-") {
                        second_chunk.clone()
                    } else {
                        first_chunk.clone()
                    }
                })
            };

            let agent = replica.agent(certifier.root_key());
            let request = Request::builder()
                .uri("/some_file")
                .header("Accept-Encoding", "gzip")
                .header("x-request-id", "some-request-id")
                .body(Bytes::new())
                .unwrap();
            let response = process_request(
                &agent,
                request,
                canister_id,
                false,
                None,
                None,
                MIN_VERIFICATION_VERSION,
            )
            .await;
            (response, queries)
        }

        #[tokio::test]
        async fn should_stitch_chunks_of_the_same_representation() {
            let (response, _) =
                request_asset_with_etags("\"v1\"", "\"v1\"", ["gzip, identity"; 2]).await;

            assert_eq!(
                response.canister_response.headers()[http_header::ETAG],
                "\"v1\""
            );
            assert_stitched_asset(response, &[1, 2, 3, 4, 5, 6]).await;
        }

        #[tokio::test]
        async fn should_not_stitch_chunks_of_different_representations() {
            // Two certified versions of an asset with the same length.
            let (response, _) =
                request_asset_with_etags("\"v1\"", "\"v2\"", ["gzip, identity"; 2]).await;

            assert_eq!(response.canister_response.status(), StatusCode::OK);
            let result = response.canister_response.into_body().collect().await;
            assert_matches::assert_matches!(
                result,
                Err(e) if e.to_string().contains("belongs to another representation")
            );
        }

        #[tokio::test]
        async fn should_request_and_verify_chunks_with_the_headers_of_the_first_request() {
            // The chunks are only verified with the headers that their queries are sent with.
            let (response, queries) =
                request_asset_with_etags("\"v1\"", "\"v1\"", ["gzip, identity"; 2]).await;
            assert_stitched_asset(response, &[1, 2, 3, 4, 5, 6]).await;

            let queries = queries.lock().unwrap();
            let contains =
                |query: &[u8], s: &str| query.windows(s.len()).any(|w| w == s.as_bytes());
            assert_eq!(queries.len(), 2);
            assert!(!contains(&queries[0], "bytes=3-"));
            assert!(contains(&queries[1], "bytes=3-"));
            for query in queries.iter() {
                assert!(contains(query, "gzip, identity"));
                assert!(!contains(query, "some-request-id"));
            }
        }

        #[tokio::test]
        async fn should_not_accept_first_chunk_certified_for_other_request_headers() {
            // The first chunk certifies the Accept-Encoding header that the gateway received,
            // not the one that it sends its queries with.
            let (response, queries) =
                request_asset_with_etags("\"v1\"", "\"v1\"", ["gzip", "gzip, identity"]).await;

            assert_eq!(
                response.canister_response.status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
            assert_matches::assert_matches!(
                response.metadata.internal_error,
                Some(HttpGatewayError::ResponseVerificationError(_))
            );
            assert_eq!(queries.lock().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn should_not_stitch_chunk_certified_for_other_request_headers() {
            // The second chunk certifies the Accept-Encoding header that the gateway received,
            // not the one that it sends its queries with.
            let (response, _) =
                request_asset_with_etags("\"v1\"", "\"v1\"", ["gzip, identity", "gzip"]).await;

            assert_eq!(response.canister_response.status(), StatusCode::OK);
            let result = response.canister_response.into_body().collect().await;
            assert_matches::assert_matches!(
                result,
                Err(e) if e.to_string().contains("CertificateVerificationFailed")
            );
        }
    }

    mod downgrade {
        use super::*;
        use crate::test_utils::{encode_http_response, MockReplica, TestCertifier};
        use ic_certification::{empty, labeled, leaf, pruned, HashTree};
        use ic_http_certification::{DefaultCelBuilder, DefaultCelExpression};
        use ic_response_verification::ResponseVerificationError;

        const FORGED_HEADER: (&str, &str) = ("Set-Cookie", "session=forged");

        /// Requests a response from a replica that answers with a valid response verification
        /// `version` proof of the body, and a forged status code and header, while the
        /// canister's metadata is `metadata`.
        async fn request_response(
            version: u16,
            metadata: impl Fn() -> HashTree + Send + Sync + 'static,
            min_verification_version: u8,
        ) -> HttpGatewayResponse {
            request_response_with_read_state_reply(
                version,
                move |canister_id| TestCertifier::new(canister_id).read_state_reply(metadata()),
                min_verification_version,
            )
            .await
        }

        /// Like [request_response], while the replica answers `read_state` requests for a
        /// canister with `read_state_reply`.
        async fn request_response_with_read_state_reply(
            version: u16,
            read_state_reply: impl Fn(Principal) -> Vec<u8> + Send + Sync + 'static,
            min_verification_version: u8,
        ) -> HttpGatewayResponse {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/").build();
            // A v1 proof covers neither the status code nor the headers.
            let status_code = if version == 1 {
                StatusCode::IM_A_TEAPOT
            } else {
                StatusCode::OK
            };
            let mut response = HttpResponse::builder()
                .with_status_code(status_code)
                .with_body(b"certified".to_vec())
                .build();
            if version == 1 {
                certifier.certify_v1("/", &mut response);
            } else {
                let cel_expr = DefaultCelBuilder::full_certification().build();
                certifier.certify_v2(
                    &request,
                    &mut response,
                    &DefaultCelExpression::Full(cel_expr),
                );
            }
            response.add_header((FORGED_HEADER.0.to_string(), FORGED_HEADER.1.to_string()));
            let reply = encode_http_response(&response);
            let replica =
                MockReplica::with_read_state_reply(move |_| reply.clone(), read_state_reply);

            let agent = replica.agent(certifier.root_key());
            let request = Request::builder().uri("/").body(Bytes::new()).unwrap();
            process_request(
                &agent,
                request,
                canister_id,
                false,
                None,
                None,
                min_verification_version,
            )
            .await
        }

        fn supported_versions(versions: &'static str) -> impl Fn() -> HashTree + Send + Sync {
            move || {
                labeled(
                    "supported_certificate_versions",
                    leaf(versions.as_bytes().to_vec()),
                )
            }
        }

        /// Asserts that the response is an error response that carries none of the received
        /// status code and headers.
        fn assert_rejected(response: &HttpGatewayResponse) {
            assert_eq!(
                response.canister_response.status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
            assert!(response
                .canister_response
                .headers()
                .get(FORGED_HEADER.0)
                .is_none());
            assert_eq!(response.metadata.response_verification_version, None);
        }

        #[tokio::test]
        async fn should_reject_v1_response_if_canister_supports_v2() {
            for versions in ["1,2", "2", " 1 , 2 ", "1,2,3"] {
                let response =
                    request_response(1, supported_versions(versions), MIN_VERIFICATION_VERSION)
                        .await;

                assert_rejected(&response);
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(HttpGatewayError::ResponseVerificationError(
                        ResponseVerificationError::RequestedVerificationVersionMismatch {
                            min_requested_verification_version: 2,
                            requested_version: 1,
                        }
                    )),
                    "{versions}"
                );
            }
        }

        #[tokio::test]
        async fn should_reject_v1_response_if_supported_versions_cannot_be_parsed() {
            for versions in ["1,v2", "1;2"] {
                let response =
                    request_response(1, supported_versions(versions), MIN_VERIFICATION_VERSION)
                        .await;

                assert_rejected(&response);
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(HttpGatewayError::ResponseVerificationError(
                        ResponseVerificationError::RequestedVerificationVersionMismatch { .. }
                    )),
                    "{versions}"
                );
            }
        }

        #[tokio::test]
        async fn should_reject_v1_response_if_metadata_lookup_fails() {
            // the metadata is neither proven to be present nor absent
            let response = request_response(1, || pruned([0; 32]), MIN_VERIFICATION_VERSION).await;

            assert_rejected(&response);
            assert_matches::assert_matches!(
                &response.metadata.internal_error,
                Some(HttpGatewayError::AgentError(e))
                    if matches!(e.as_ref(), AgentError::LookupPathUnknown(_))
            );
        }

        #[tokio::test]
        async fn should_reject_v1_response_if_delegation_lookup_fails_with_absent_path() {
            // The lookup of the canister ranges in the delegation of the read_state certificate
            // fails with an absent path, which says nothing about the canister's metadata.
            let response = request_response_with_read_state_reply(
                1,
                |canister_id| {
                    TestCertifier::new(canister_id).read_state_reply_with_absent_delegation_path()
                },
                MIN_VERIFICATION_VERSION,
            )
            .await;

            assert_rejected(&response);
            assert_matches::assert_matches!(
                &response.metadata.internal_error,
                Some(HttpGatewayError::AgentError(e))
                    if matches!(e.as_ref(), AgentError::LookupPathAbsent(path)
                        if path.first().is_some_and(|label| label.as_bytes() == b"subnet"))
            );
        }

        #[tokio::test]
        async fn should_accept_v1_response_if_canister_does_not_support_v2() {
            let metadata: [Box<dyn Fn() -> HashTree + Send + Sync>; 3] = [
                Box::new(empty),
                Box::new(supported_versions("1")),
                Box::new(supported_versions("")),
            ];
            for metadata in metadata {
                let response = request_response(1, metadata, MIN_VERIFICATION_VERSION).await;

                assert!(response.metadata.internal_error.is_none());
                assert_eq!(response.metadata.response_verification_version, Some(1));
                assert_eq!(response.canister_response.status(), StatusCode::IM_A_TEAPOT);
            }
        }

        #[tokio::test]
        async fn should_reject_v1_response_below_min_verification_version() {
            let response = request_response(1, empty, 2).await;

            assert_rejected(&response);
            assert_matches::assert_matches!(
                &response.metadata.internal_error,
                Some(HttpGatewayError::ResponseVerificationError(
                    ResponseVerificationError::RequestedVerificationVersionMismatch {
                        min_requested_verification_version: 2,
                        requested_version: 1,
                    }
                ))
            );
        }

        #[tokio::test]
        async fn should_return_certified_skip_with_its_certificate_expression() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/").build();
            let mut response = HttpResponse::builder()
                .with_status_code(StatusCode::IM_A_TEAPOT)
                .with_body(b"uncertified".to_vec())
                .build();
            certifier.certify_v2(&request, &mut response, &DefaultCelExpression::Skip);
            response.add_header((FORGED_HEADER.0.to_string(), FORGED_HEADER.1.to_string()));
            let reply = encode_http_response(&response);
            let replica = MockReplica::new(move |_| reply.clone());
            let agent = replica.agent(certifier.root_key());
            let request = Request::builder().uri("/").body(Bytes::new()).unwrap();

            let response =
                process_request(&agent, request, canister_id, false, None, None, 2).await;

            // The skip is certified with version 2, the response itself is not certified.
            assert!(response.metadata.internal_error.is_none());
            assert_eq!(response.metadata.response_verification_version, Some(2));
            assert!(!response.metadata.streamed_with_unverified_callbacks);
            let response = response.canister_response;
            assert_eq!(response.status(), StatusCode::IM_A_TEAPOT);
            assert_eq!(response.headers()[FORGED_HEADER.0], FORGED_HEADER.1);
            // A caller that requires certified responses tells it apart by this header.
            let certificate_expression = response.headers()[CERTIFICATE_EXPRESSION_HEADER_NAME]
                .to_str()
                .unwrap();
            assert!(certificate_expression.contains("no_certification"));
        }

        #[tokio::test]
        async fn should_reject_certified_skip_with_another_certificate_expression() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/").build();
            let mut response = HttpResponse::builder()
                .with_status_code(StatusCode::IM_A_TEAPOT)
                .with_body(b"uncertified".to_vec())
                .build();
            certifier.certify_v2(&request, &mut response, &DefaultCelExpression::Skip);
            // An expression that does not skip verification, which whoever reads the first
            // IC-CertificateExpression header of the response would take for the verified one
            // if it is in front, since verification uses the last one.
            let forged_expression = (
                CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(),
                DefaultCelBuilder::full_certification().build().to_string(),
            );
            let headers = response.headers().to_vec();
            let orders = [
                [vec![forged_expression.clone()], headers.clone()].concat(),
                [headers, vec![forged_expression]].concat(),
            ];
            for headers in orders {
                let response = HttpResponse::builder()
                    .with_status_code(StatusCode::IM_A_TEAPOT)
                    .with_headers(headers)
                    .with_body(b"uncertified".to_vec())
                    .build();
                let reply = encode_http_response(&response);
                let replica = MockReplica::new(move |_| reply.clone());
                let agent = replica.agent(certifier.root_key());
                let request = Request::builder().uri("/").body(Bytes::new()).unwrap();

                let response =
                    process_request(&agent, request, canister_id, false, None, None, 2).await;

                assert_rejected(&response);
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(HttpGatewayError::AgentError(e))
                        if e.to_string().contains("multiple IC-CertificateExpression headers")
                );
            }
        }

        #[tokio::test]
        async fn should_reject_certified_skip_whose_certificate_expression_is_nominated() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/").build();
            for connection in [
                "IC-CertificateExpression",
                "close , ic-certificateexpression",
            ] {
                let mut response = HttpResponse::builder()
                    .with_status_code(StatusCode::IM_A_TEAPOT)
                    .with_body(b"uncertified".to_vec())
                    .build();
                certifier.certify_v2(&request, &mut response, &DefaultCelExpression::Skip);
                // The response would be returned without the header that tells that
                // verification is skipped for it.
                response.add_header(("Connection".to_string(), connection.to_string()));
                let reply = encode_http_response(&response);
                let replica = MockReplica::new(move |_| reply.clone());
                let agent = replica.agent(certifier.root_key());
                let request = Request::builder().uri("/").body(Bytes::new()).unwrap();

                let response =
                    process_request(&agent, request, canister_id, false, None, None, 2).await;

                assert_rejected(&response);
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(HttpGatewayError::AgentError(e))
                        if e.to_string().contains("nominated by the Connection header")
                );
            }
        }

        #[tokio::test]
        async fn should_return_certified_skip_with_its_certificate_expression_to_head_request() {
            // The response loses its body, not the header that tells that verification is
            // skipped for it.
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/").build();
            let mut response = HttpResponse::builder()
                .with_status_code(StatusCode::OK)
                .with_body(b"uncertified".to_vec())
                .build();
            certifier.certify_v2(&request, &mut response, &DefaultCelExpression::Skip);
            let reply = encode_http_response(&response);
            let replica = MockReplica::new(move |_| reply.clone());
            let agent = replica.agent(certifier.root_key());
            let request = Request::builder()
                .method("HEAD")
                .uri("/")
                .body(Bytes::new())
                .unwrap();
            let response =
                process_request(&agent, request, canister_id, false, None, None, 2).await;
            assert!(response.metadata.internal_error.is_none());
            assert_eq!(response.metadata.response_verification_version, Some(2));
            let response = response.canister_response;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[http_header::CONTENT_LENGTH], "11");
            let expression = response.headers()[CERTIFICATE_EXPRESSION_HEADER_NAME]
                .to_str()
                .unwrap();
            assert!(expression.contains("no_certification"));
            assert!(response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty());
        }

        #[tokio::test]
        async fn should_not_return_certificate_expression_of_skip_for_certified_response() {
            let response = request_response(2, || pruned([0; 32]), 2).await;

            assert_eq!(response.metadata.response_verification_version, Some(2));
            let headers = response.canister_response.headers();
            assert!(headers
                .get(CERTIFICATE_EXPRESSION_HEADER_NAME)
                .and_then(|value| value.to_str().ok())
                .is_none_or(|value| !value.contains("no_certification")));
        }

        #[tokio::test]
        async fn should_accept_v2_response_with_min_verification_version() {
            // The canister's metadata is not looked up for a v2 response.
            let response = request_response(2, || pruned([0; 32]), 2).await;

            assert!(response.metadata.internal_error.is_none());
            assert_eq!(response.metadata.response_verification_version, Some(2));
            assert_eq!(response.canister_response.status(), StatusCode::OK);
            // only certified headers are served
            assert!(response
                .canister_response
                .headers()
                .get(FORGED_HEADER.0)
                .is_none());
        }
    }

    mod v1_headers {
        use super::*;
        use crate::test_utils::{encode_http_response, MockReplica, TestCertifier};

        /// Requests `/` from a replica that answers with a response with `status_code` and
        /// `headers` whose body is certified with response verification v1.
        async fn request_v1_response(
            status_code: StatusCode,
            headers: &[(&str, &str)],
        ) -> HttpGatewayResponse {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let mut response = HttpResponse::builder()
                .with_status_code(status_code)
                .with_headers(
                    headers
                        .iter()
                        .map(|(name, value)| (name.to_string(), value.to_string()))
                        .collect(),
                )
                .with_body(b"certified body".to_vec())
                .build();
            certifier.certify_v1("/", &mut response);
            let reply = encode_http_response(&response);
            let replica = MockReplica::new(move |_| reply.clone());
            let agent = replica.agent(certifier.root_key());
            let request = Request::builder().uri("/").body(Bytes::new()).unwrap();

            process_request(
                &agent,
                request,
                canister_id,
                false,
                None,
                None,
                MIN_VERIFICATION_VERSION,
            )
            .await
        }

        #[tokio::test]
        async fn should_reject_uncertified_redirect_and_gone_status_codes() {
            let headers = [("Location", "https://example.com")];
            for status_code in [300, 301, 302, 304, 308, 399, 410] {
                let status_code = StatusCode::from_u16(status_code).unwrap();
                let response = request_v1_response(status_code, &headers).await;

                assert_eq!(response.metadata.response_verification_version, Some(1));
                let response = response.canister_response;
                assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
                assert!(!response.headers().contains_key(http_header::LOCATION));
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(
                    body, "Response verification v1 does not allow redirects or 410 responses",
                    "{status_code}"
                );
            }
        }

        #[tokio::test]
        async fn should_serve_other_uncertified_status_codes() {
            for status_code in [200, 299, 400, 404, 409, 411, 500] {
                let status_code = StatusCode::from_u16(status_code).unwrap();
                let response = request_v1_response(status_code, &[]).await;

                assert_eq!(response.metadata.response_verification_version, Some(1));
                assert_eq!(response.canister_response.status(), status_code);
            }
        }

        #[tokio::test]
        async fn should_frame_v1_response_without_its_denied_headers() {
            // The headers of a v1 response are not certified: some are dropped for that, and
            // the ones that frame the response are made to agree with its body.
            let headers = [
                ("Connection", "x-hop"),
                ("X-Hop", "1"),
                ("Cache-Control", "max-age=1"),
                ("Content-Length", "3"),
                ("X-Keep", "1"),
            ];
            let response = request_v1_response(StatusCode::OK, &headers).await;
            assert_eq!(response.metadata.response_verification_version, Some(1));
            let response = response.canister_response;
            let mut names: Vec<_> = response
                .headers()
                .keys()
                .map(|name| name.as_str())
                .collect();
            names.sort();
            assert_eq!(names, ["content-length", "ic-certificate", "x-keep"]);
            assert_eq!(response.headers()[http_header::CONTENT_LENGTH], "14");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, "certified body");
        }

        #[tokio::test]
        async fn should_drop_uncertified_redirect_and_cache_headers() {
            let headers = [
                ("Content-Type", "text/html"),
                ("X-Custom", "kept"),
                ("Cache-Control", "max-age=31536000"),
                ("REFRESH", "0; url=https://example.com"),
                ("Expires", "Thu, 01 Jan 2099 00:00:00 GMT"),
                ("Pragma", "cache"),
                ("Last-Modified", "Thu, 01 Jan 1970 00:00:00 GMT"),
                ("Surrogate-Control", "max-age=31536000"),
                ("CDN-Cache-Control", "max-age=31536000"),
                ("Cloudflare-CDN-Cache-Control", "max-age=31536000"),
                ("Edge-Control", "cache-maxage=365d"),
                ("X-Accel-Expires", "31536000"),
                ("X-Accel-Redirect", "/internal/other"),
            ];
            let response = request_v1_response(StatusCode::OK, &headers).await;

            assert_eq!(response.metadata.response_verification_version, Some(1));
            assert_eq!(response.canister_response.status(), StatusCode::OK);
            let names: Vec<_> = response
                .canister_response
                .headers()
                .keys()
                .map(|name| name.as_str())
                .collect();
            assert_eq!(names, ["content-type", "x-custom", "ic-certificate"]);
        }
    }

    mod framing {
        use super::*;
        use crate::test_utils::{encode_http_response, MockReplica, TestCertifier};
        use ic_http_certification::{
            DefaultCelBuilder, DefaultCelExpression, DefaultResponseCertification,
        };

        const BODY: &[u8] = b"hello world";

        #[derive(Clone, Copy, Debug)]
        enum Certification {
            None,
            V1,
            V2Skip,
            /// All the headers of the response are certified.
            V2Headers,
            /// Only the headers with these names are certified.
            V2SomeHeaders(&'static [&'static str]),
        }

        const CERTIFICATIONS: [Certification; 4] = [
            Certification::None,
            Certification::V1,
            Certification::V2Skip,
            Certification::V2Headers,
        ];

        /// Requests `/` with `method` from a replica that answers with a 200 response with
        /// `headers` and `body`, certified with `certification`, its headers included.
        async fn request(
            method: Method,
            headers: &[(&str, &str)],
            body: &[u8],
            certification: Certification,
        ) -> HttpGatewayResponse {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let http_request = HttpRequest::get("/").build();
            let mut response = HttpResponse::builder()
                .with_status_code(StatusCode::OK)
                .with_headers(
                    headers
                        .iter()
                        .map(|(name, value)| (name.to_string(), value.to_string()))
                        .collect(),
                )
                .with_body(body.to_vec())
                .build();
            match certification {
                Certification::None => {}
                Certification::V1 => certifier.certify_v1("/", &mut response),
                Certification::V2Skip => {
                    certifier.certify_v2(&http_request, &mut response, &DefaultCelExpression::Skip)
                }
                Certification::V2Headers | Certification::V2SomeHeaders(_) => {
                    let names = match certification {
                        Certification::V2SomeHeaders(names) => names.to_vec(),
                        _ => headers.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
                    };
                    let cel_expr = DefaultCelBuilder::response_only_certification()
                        .with_response_certification(
                            DefaultResponseCertification::certified_response_headers(names),
                        )
                        .build();
                    certifier.certify_v2(
                        &http_request,
                        &mut response,
                        &DefaultCelExpression::ResponseOnly(cel_expr),
                    );
                }
            }
            let encoded = encode_http_response(&response);
            let replica = MockReplica::new(move |_| encoded.clone());
            let agent = replica.agent(certifier.root_key());
            let request = Request::builder()
                .method(method)
                .uri("/")
                .body(Bytes::new())
                .unwrap();
            let skip_verification = matches!(certification, Certification::None);
            process_request(
                &agent,
                request,
                canister_id,
                skip_verification,
                None,
                None,
                MIN_VERIFICATION_VERSION,
            )
            .await
        }

        fn content_lengths(response: &CanisterResponse) -> Vec<&str> {
            response
                .headers()
                .get_all(http_header::CONTENT_LENGTH)
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect()
        }

        #[tokio::test]
        async fn should_give_full_body_its_own_content_length() {
            let lengths: [&[&str]; 7] = [
                &["11"],
                &["3"],
                &["100"],
                &["abc"],
                &["+11"],
                &["11", "11"],
                &["3", "11"],
            ];
            for certification in CERTIFICATIONS {
                for values in lengths {
                    let headers = values
                        .iter()
                        .map(|value| ("content-length", *value))
                        .collect::<Vec<_>>();
                    let response = request(Method::GET, &headers, BODY, certification).await;

                    let response = response.canister_response;
                    assert_eq!(response.status(), StatusCode::OK, "{certification:?}");
                    assert_eq!(content_lengths(&response), ["11"], "{certification:?}");
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(body, BODY);
                }
            }
        }

        #[tokio::test]
        async fn should_not_add_content_length_to_full_body() {
            for certification in CERTIFICATIONS {
                let response = request(Method::GET, &[], BODY, certification).await;

                assert!(content_lengths(&response.canister_response).is_empty());
            }
        }

        #[tokio::test]
        async fn should_remove_hop_by_hop_headers() {
            let headers = [
                ("transfer-encoding", "chunked"),
                ("connection", "keep-alive"),
                ("keep-alive", "timeout=5"),
                ("proxy-connection", "keep-alive"),
                ("te", "trailers"),
                ("trailer", "expires"),
                ("upgrade", "websocket"),
                ("content-type", "text/plain"),
            ];
            for certification in CERTIFICATIONS {
                let response = request(Method::GET, &headers, BODY, certification).await;

                let response = response.canister_response;
                assert_eq!(response.status(), StatusCode::OK, "{certification:?}");
                for name in HOP_BY_HOP_HEADERS {
                    assert!(!response.headers().contains_key(name), "{certification:?}");
                }
                assert_eq!(response.headers()[http_header::CONTENT_TYPE], "text/plain");
            }
        }

        #[tokio::test]
        async fn should_not_remove_certified_headers_nominated_by_uncertified_connection() {
            // Anyone can add a header that is not certified to the response of the canister.
            let headers = [
                ("connection", "x-hop-only, content-security-policy"),
                ("x-hop-only", "value"),
                ("content-security-policy", "default-src 'self'"),
            ];
            let certified =
                Certification::V2SomeHeaders(&["x-hop-only", "content-security-policy"]);

            let response = request(Method::GET, &headers, BODY, certified).await;

            let response = response.canister_response;
            assert_eq!(response.status(), StatusCode::OK);
            assert!(!response.headers().contains_key("connection"));
            assert_eq!(response.headers()["x-hop-only"], "value");
            assert_eq!(
                response.headers()["content-security-policy"],
                "default-src 'self'"
            );
        }

        #[tokio::test]
        async fn should_remove_body_of_error_response_to_head_request() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            // a response without a certificate, which fails verification
            let response = HttpResponse::builder()
                .with_status_code(StatusCode::OK)
                .with_body(BODY.to_vec())
                .build();
            let encoded = encode_http_response(&response);
            // a request that cannot be converted, and one whose response cannot be verified
            let requests = |method: Method| {
                [
                    Request::builder().method(method.clone()).uri("/").header(
                        "x-not-a-string",
                        http_header::HeaderValue::from_bytes(&[0xff]).unwrap(),
                    ),
                    Request::builder().method(method).uri("/"),
                ]
                .map(|request| request.body(Bytes::new()).unwrap())
            };
            let statuses = [StatusCode::BAD_REQUEST, StatusCode::INTERNAL_SERVER_ERROR];

            for (method, has_body) in [(Method::GET, true), (Method::HEAD, false)] {
                for (request, status) in requests(method).into_iter().zip(statuses) {
                    let encoded = encoded.clone();
                    let replica = MockReplica::new(move |_| encoded.clone());
                    let agent = replica.agent(certifier.root_key());

                    let response = process_request(
                        &agent,
                        request,
                        canister_id,
                        false,
                        None,
                        None,
                        MIN_VERIFICATION_VERSION,
                    )
                    .await;

                    assert!(response.metadata.internal_error.is_some());
                    let response = response.canister_response;
                    assert_eq!(response.status(), status);
                    assert_eq!(
                        response.headers()[http_header::CONTENT_TYPE],
                        "text/plain; charset=utf-8"
                    );
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(!body.is_empty(), has_body, "{status}");
                }
            }
        }

        #[tokio::test]
        async fn should_remove_headers_nominated_by_connection() {
            let headers = [
                ("connection", "x-hop-only"),
                ("connection", "close , X-Other-Hop,,not a token"),
                ("x-hop-only", "value"),
                ("x-other-hop", "value"),
                ("x-end-to-end", "value"),
            ];
            for certification in CERTIFICATIONS {
                let response = request(Method::GET, &headers, BODY, certification).await;

                let response = response.canister_response;
                assert_eq!(response.status(), StatusCode::OK, "{certification:?}");
                for name in ["connection", "x-hop-only", "x-other-hop"] {
                    assert!(!response.headers().contains_key(name), "{certification:?}");
                }
                assert_eq!(response.headers()["x-end-to-end"], "value");
            }
        }

        async fn collect_body(response: CanisterResponse) -> Result<Bytes, String> {
            let body = response.into_body().collect().await;
            body.map(|body| body.to_bytes()).map_err(|e| e.to_string())
        }

        #[tokio::test]
        async fn should_keep_single_content_length_of_head_response() {
            // the Content-Length headers and the body of the response to a HEAD request, and
            // the Content-Length headers expected: the single length that the response states,
            // or else that of its body, unless it is empty
            let inputs: [(&[&str], &[u8], &[&str]); 9] = [
                (&["11"], BODY, &["11"]),
                (&["100"], BODY, &["100"]),
                (&["11"], b"", &["11"]),
                (&["abc"], BODY, &["11"]),
                (&["11", "11"], BODY, &["11"]),
                (&[], BODY, &["11"]),
                (&["abc"], b"", &[]),
                (&["11", "11"], b"", &[]),
                (&[], b"", &[]),
            ];
            for (values, body, expected) in inputs {
                let headers = values
                    .iter()
                    .map(|value| ("content-length", *value))
                    .collect::<Vec<_>>();
                let response = request(Method::HEAD, &headers, body, Certification::None).await;

                let response = response.canister_response;
                assert_eq!(content_lengths(&response), expected, "{values:?}");
                assert_eq!(collect_body(response).await.unwrap(), "");
            }
        }

        /// A response that streams `chunks`, one frame for each.
        fn streamed_response(
            content_lengths: &[&str],
            chunks: &[&'static [u8]],
        ) -> CanisterResponse {
            let chunks = chunks
                .iter()
                .map(|chunk| Ok(Bytes::from_static(chunk)))
                .collect();
            streamed_response_of(content_lengths, chunks)
        }

        type Chunks = Vec<Result<Bytes, AgentError>>;

        /// A response that streams `chunks`, one frame for each, until one of them is an error.
        fn streamed_response_of(content_lengths: &[&str], chunks: Chunks) -> CanisterResponse {
            let frames = chunks
                .into_iter()
                .map(|chunk| chunk.map(Frame::data))
                .collect::<Vec<_>>();
            let mut response =
                Response::new(Either::Left(StreamBody::new(stream::iter(frames).boxed())));
            for value in content_lengths {
                response.headers_mut().append(
                    http_header::CONTENT_LENGTH,
                    http_header::HeaderValue::from_str(value).unwrap(),
                );
            }
            response
        }

        fn full_response(content_lengths: &[&str], body: &'static [u8]) -> CanisterResponse {
            streamed_response(content_lengths, &[])
                .map(|_| Either::Right(Full::from(Bytes::from_static(body))))
        }

        fn with_status(mut response: CanisterResponse, status: StatusCode) -> CanisterResponse {
            *response.status_mut() = status;
            response
        }

        /// A response with a full body, one with an empty full body and one with a streamed
        /// body, all with `status` and `content_lengths`.
        fn responses(status: StatusCode, content_lengths: &[&str]) -> [CanisterResponse; 3] {
            [
                full_response(content_lengths, BODY),
                full_response(content_lengths, b""),
                streamed_response(content_lengths, &[b"hello", b" world"]),
            ]
            .map(|response| with_status(response, status))
        }

        const CONTENT_LENGTHS: [&[&str]; 5] = [&["11"], &["0"], &["100"], &["abc"], &["11", "11"]];

        #[tokio::test]
        async fn should_remove_content_length_and_body_of_response_with_status_1xx_204_or_205() {
            let statuses = [
                StatusCode::CONTINUE,
                StatusCode::SWITCHING_PROTOCOLS,
                StatusCode::EARLY_HINTS,
                StatusCode::NO_CONTENT,
                StatusCode::RESET_CONTENT,
            ];
            for status in statuses {
                for values in CONTENT_LENGTHS {
                    for method in [Method::GET, Method::HEAD, Method::CONNECT] {
                        for response in responses(status, values) {
                            let response = frame_response(response, &method);

                            assert_eq!(response.status(), status);
                            assert!(content_lengths(&response).is_empty(), "{status} {values:?}");
                            assert_eq!(collect_body(response).await.unwrap(), "");
                        }
                    }
                }
            }
        }

        #[tokio::test]
        async fn should_remove_content_length_and_body_of_successful_connect_response() {
            for status in [StatusCode::OK, StatusCode::ACCEPTED] {
                for values in CONTENT_LENGTHS {
                    for response in responses(status, values) {
                        let response = frame_response(response, &Method::CONNECT);

                        assert_eq!(response.status(), status);
                        assert!(content_lengths(&response).is_empty(), "{status} {values:?}");
                        assert_eq!(collect_body(response).await.unwrap(), "");
                    }
                }
            }
        }

        #[tokio::test]
        async fn should_frame_unsuccessful_connect_response_from_its_body() {
            let statuses = [
                StatusCode::FORBIDDEN,
                StatusCode::METHOD_NOT_ALLOWED,
                StatusCode::BAD_GATEWAY,
            ];
            for status in statuses {
                let [full, empty, streamed] = responses(status, &["11"])
                    .map(|response| frame_response(response, &Method::CONNECT));
                assert_eq!(content_lengths(&full), ["11"]);
                assert_eq!(collect_body(full).await.unwrap(), BODY);
                assert_eq!(content_lengths(&empty), ["0"]);
                assert_eq!(collect_body(empty).await.unwrap(), "");
                assert_eq!(content_lengths(&streamed), ["11"]);
                assert_eq!(collect_body(streamed).await.unwrap(), BODY);

                let [full, _, streamed] = responses(status, &["5"])
                    .map(|response| frame_response(response, &Method::CONNECT));
                assert_eq!(content_lengths(&full), ["11"]);
                assert_eq!(collect_body(full).await.unwrap(), BODY);
                assert_eq!(content_lengths(&streamed), ["5"]);
                assert!(collect_body(streamed).await.is_err());
            }
        }

        #[tokio::test]
        async fn should_keep_single_content_length_and_remove_body_of_304_response() {
            let inputs: [(&[&str], &[&str]); 5] = [
                (&["11"], &["11"]),
                (&["100"], &["100"]),
                (&["abc"], &[]),
                (&["11", "11"], &[]),
                (&[], &[]),
            ];
            for (values, expected) in inputs {
                for response in responses(StatusCode::NOT_MODIFIED, values) {
                    let response = frame_response(response, &Method::GET);

                    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
                    assert_eq!(content_lengths(&response), expected);
                    assert_eq!(collect_body(response).await.unwrap(), "");
                }
            }
        }

        #[tokio::test]
        async fn should_remove_streamed_body_of_head_response() {
            let response = streamed_response(&["11"], &[b"hello", b" world"]);

            let response = frame_response(response, &Method::HEAD);

            assert_eq!(content_lengths(&response), ["11"]);
            assert_eq!(collect_body(response).await.unwrap(), "");
        }

        #[tokio::test]
        async fn should_not_give_known_length_of_zero_to_response_of_unknown_length() {
            // An HTTP server may state the exact length of a body as the Content-Length of its
            // response: the empty body that stands in for a streamed one must not have one.
            let responses = [
                (Method::HEAD, StatusCode::OK),
                (Method::GET, StatusCode::NOT_MODIFIED),
                (Method::HEAD, StatusCode::NOT_MODIFIED),
            ];
            for (method, status) in responses {
                let response = with_status(streamed_response(&[], &[b"hello"]), status);

                let response = frame_response(response, &method);

                assert!(content_lengths(&response).is_empty());
                assert_eq!(
                    response.body().size_hint().exact(),
                    None,
                    "{method} {status}"
                );
                assert_eq!(collect_body(response).await.unwrap(), "");
            }

            // the length of a full body is known, and stated for a response to a HEAD request
            let response = frame_response(full_response(&[], BODY), &Method::HEAD);
            assert_eq!(content_lengths(&response), ["11"]);
            assert_eq!(response.body().size_hint().exact(), Some(0));
        }

        #[tokio::test]
        async fn should_fail_stream_without_length_of_content_length() {
            let inputs: [(&str, &[&'static [u8]], bool); 5] = [
                ("11", &[b"hello", b" world"], true),
                ("3", &[b"hello", b" world"], false),
                ("100", &[b"hello", b" world"], false),
                ("5", &[b"hello", b" world"], false),
                ("5", &[], false),
            ];
            for (content_length, chunks, is_ok) in inputs {
                let response = streamed_response(&[content_length], chunks);

                let response = frame_response(response, &Method::GET);

                assert_eq!(content_lengths(&response), [content_length]);
                let body = collect_body(response).await;
                assert_eq!(body.is_ok(), is_ok, "{content_length}");
            }
        }

        #[tokio::test]
        async fn should_read_stream_with_content_length_of_zero() {
            // The header is removed, so that an HTTP server reads the body, which must be empty.
            let response = frame_response(streamed_response(&["0"], &[]), &Method::GET);
            assert!(content_lengths(&response).is_empty());
            assert_eq!(collect_body(response).await.unwrap(), "");

            let response = frame_response(streamed_response(&["0"], &[b"hello"]), &Method::GET);
            assert!(content_lengths(&response).is_empty());
            assert!(collect_body(response).await.is_err());
        }

        fn stream_error() -> AgentError {
            AgentError::InvalidHttpResponse("failed callback".to_string())
        }

        #[tokio::test]
        async fn should_not_pass_on_last_frame_of_stream_that_does_not_end_after_it() {
            let chunk = |chunk: &'static str| Ok(Bytes::from_static(chunk.as_bytes()));
            // Each stream reaches its Content-Length of 5, then goes on, fails, or ends. The
            // frames expected are data, or an error with a message.
            let inputs: [(Chunks, &[Result<&str, &str>]); 5] = [
                (vec![chunk("hello"), chunk("!")], &[Err("Streamed body")]),
                (
                    vec![chunk("hello"), Err(stream_error())],
                    &[Err("failed callback")],
                ),
                (
                    vec![chunk("he"), chunk("llo"), chunk("!")],
                    &[Ok("he"), Err("Streamed body")],
                ),
                (vec![chunk("hello")], &[Ok("hello")]),
                (vec![chunk("hello"), chunk("")], &[Ok("hello"), Ok("")]),
            ];
            for (chunks, expected) in inputs {
                let response = streamed_response_of(&["5"], chunks);

                let response = frame_response(response, &Method::GET);

                assert_eq!(content_lengths(&response), ["5"]);
                let frames = response
                    .into_body()
                    .into_data_stream()
                    .map(|frame| frame.map_err(|e| e.to_string()))
                    .collect::<Vec<_>>()
                    .await;
                assert_eq!(frames.len(), expected.len(), "{frames:?}");
                for (frame, expected) in frames.iter().zip(expected) {
                    match (frame, expected) {
                        (Ok(data), Ok(expected)) => assert_eq!(data, expected),
                        (Err(e), Err(expected)) => assert!(e.contains(expected), "{e}"),
                        _ => panic!("unexpected frames {frames:?}"),
                    }
                }
            }
        }

        /// Sends `response` with an HTTP/1.1 server, and returns the bytes that a client
        /// receives until the connection is closed.
        async fn send_over_http1(response: CanisterResponse) -> Vec<u8> {
            send_over_http1_in_answer_to(response, "GET").await
        }

        /// Sends `response` with an HTTP/1.1 server, in answer to a request with `method`, and
        /// returns the bytes that a client receives until the connection is closed.
        async fn send_over_http1_in_answer_to(response: CanisterResponse, method: &str) -> Vec<u8> {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let response = std::sync::Mutex::new(Some(response));
                let service = hyper::service::service_fn(|_| {
                    let response = response.lock().unwrap().take().unwrap();
                    async move { Ok::<_, std::convert::Infallible>(response) }
                });
                // the connection fails if the body of the response does
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });

            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            let request =
                format!("{method} / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut received = vec![];
            // the server may reset the connection of a response that fails
            let _ = client.read_to_end(&mut received).await;
            server.await.unwrap();
            received
        }

        /// The head, in lowercase, and the body, as it is on the wire, of an HTTP/1.1 response
        /// that is complete: its body has the length of its Content-Length header, or the last
        /// chunk of a chunked body.
        fn complete_http1_response(received: &[u8]) -> Option<(String, &[u8])> {
            let head_length = received.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
            let (head, body) = received.split_at(head_length);
            let head = String::from_utf8(head.to_vec()).unwrap().to_lowercase();
            let content_length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map(|length| length.parse::<usize>().unwrap());
            let is_complete = match content_length {
                Some(length) => body.len() == length,
                None => head.contains("transfer-encoding: chunked") && body.ends_with(b"0\r\n\r\n"),
            };
            is_complete.then_some((head, body))
        }

        #[tokio::test]
        async fn should_not_send_complete_http1_response_unless_stream_has_its_content_length() {
            let chunk = |chunk: &'static str| Ok(Bytes::from_static(chunk.as_bytes()));

            let response = streamed_response_of(&["11"], vec![chunk("hello"), chunk(" world")]);
            let received = send_over_http1(frame_response(response, &Method::GET)).await;
            let (head, body) = complete_http1_response(&received).unwrap();
            assert!(head.contains("content-length: 11\r\n"), "{head}");
            assert_eq!(body, BODY);

            // a zero length is not advertised, so that the server reads the body
            let response = streamed_response_of(&["0"], vec![]);
            let received = send_over_http1(frame_response(response, &Method::GET)).await;
            let (head, body) = complete_http1_response(&received).unwrap();
            assert!(!head.contains("content-length"), "{head}");
            assert_eq!(body, b"0\r\n\r\n");

            // the body goes on, fails, or ends early
            let inputs = [
                ("5", vec![chunk("hello"), chunk(" world")]),
                ("5", vec![chunk("hello"), Err(stream_error())]),
                ("11", vec![chunk("hello"), chunk(" world"), chunk("!")]),
                (
                    "11",
                    vec![chunk("hello"), chunk(" world"), Err(stream_error())],
                ),
                ("100", vec![chunk("hello"), chunk(" world")]),
                ("0", vec![chunk("hello")]),
            ];
            for (content_length, chunks) in inputs {
                let response = streamed_response_of(&[content_length], chunks);
                let received = send_over_http1(frame_response(response, &Method::GET)).await;
                assert_eq!(
                    complete_http1_response(&received),
                    None,
                    "{content_length} {:?}",
                    String::from_utf8_lossy(&received)
                );
            }
        }

        #[tokio::test]
        async fn should_send_length_of_get_response_in_http1_response_to_head_request() {
            // (the response of the canister, the Content-Length header on the wire)
            let inputs = [
                (full_response(&[], BODY), Some("11")),
                (full_response(&["11"], b""), Some("11")),
                (
                    streamed_response(&["11"], &[b"hello", b" world"]),
                    Some("11"),
                ),
                // a body of unknown length: no length, rather than one of zero
                (streamed_response(&[], &[b"hello", b" world"]), None),
            ];
            for (response, expected) in inputs {
                let response = frame_response(response, &Method::HEAD);
                let received = send_over_http1_in_answer_to(response, "HEAD").await;

                let received = String::from_utf8(received).unwrap().to_lowercase();
                let (head, body) = received.split_once("\r\n\r\n").unwrap();
                assert_eq!(body, "", "{head}");
                let content_length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "));
                assert_eq!(content_length, expected, "{head}");
            }
        }

        #[tokio::test]
        async fn should_remove_invalid_content_length_of_stream() {
            let inputs: [&[&str]; 3] = [&["abc"], &["11", "11"], &["-1"]];
            for values in inputs {
                let response = streamed_response(values, &[b"hello world"]);

                let response = frame_response(response, &Method::GET);

                assert!(content_lengths(&response).is_empty());
                assert_eq!(collect_body(response).await.unwrap(), BODY);
            }
        }
    }
}
