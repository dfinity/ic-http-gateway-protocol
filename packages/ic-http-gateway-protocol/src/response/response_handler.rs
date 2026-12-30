use crate::protocol::{check_certificate_expression_header, validate};
use crate::{
    HttpGatewayResponseBody, ResponseBodyStream, ResponseBodyStreamItem, StreamingCallbackCount,
};
use bytes::Bytes;
use candid::{decode_args_with_config, utils::ArgumentDecoder, DecoderConfig, Principal};
use futures::{future, stream, Stream, StreamExt, TryStreamExt};
use http_body::Frame;
use http_body_util::{BodyExt, Full};
use ic_agent::{Agent, AgentError};
use ic_http_certification::{HttpRequest, HttpResponse, StatusCode};
use ic_response_verification::{
    types::VerificationInfo, MAX_VERIFICATION_VERSION, MIN_VERIFICATION_VERSION,
};
use ic_utils::interfaces::http_request::HeaderField;
use ic_utils::{
    call::SyncCall,
    interfaces::http_request::{
        HttpRequestCanister, HttpRequestStreamingCallbackAny, HttpResponse as AgentResponse,
        StreamingCallbackHttpResponse, StreamingStrategy, Token,
    },
};

// Limit the total number of calls made to stream the body of one response to 1000 for now.
static MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT: usize = 1000;

// Limit the number of Stream Callbacks buffered
static STREAM_CALLBACK_BUFFER: usize = 2;

pub type AgentResponseAny = AgentResponse<Token, HttpRequestStreamingCallbackAny>;

/// The most work that decoding the streaming token of one reply may take, as counted by
/// [`DecoderConfig::set_skipping_quota`]: at least one unit per byte of the token's values on the
/// wire and per value it holds, and more for the elements of vectors and the fields of records, so
/// this also bounds the size of the decoded token.
///
/// The quota is shared by all the values of a reply that have no fixed type: the token, the
/// streaming callback, and any field that is not part of the interface, which is skipped. A reply
/// to `http_request`, `http_request_update` or a streaming callback that needs more for them is
/// rejected while it is decoded, before the token is built. This applies whether or not the
/// reply has a streaming strategy: one with an unknown field of 10 kB is rejected, for instance.
/// The status code, headers and body have a fixed type and are not counted. The tokens of asset
/// canisters, small records, need a few hundred.
pub const MAX_STREAMING_TOKEN_DECODING_COST: usize = 10_000;

/// Decodes the reply of `http_request`, `http_request_update` or a streaming callback, limiting
/// the work spent on its streaming token, and on its other values of no fixed type, to
/// [`MAX_STREAMING_TOKEN_DECODING_COST`].
///
/// The error for a reply that cannot be decoded does not include the reply: by default, it would
/// come with a hex dump of all of it, twice its size, which would be kept with the error and
/// copied into the error response.
pub(crate) fn decode_reply<T: for<'a> ArgumentDecoder<'a>>(bytes: &[u8]) -> Result<T, AgentError> {
    let mut config = DecoderConfig::new();
    config.set_skipping_quota(MAX_STREAMING_TOKEN_DECODING_COST);
    config.set_full_error_message(false);
    decode_args_with_config(bytes, &config).map_err(|e| AgentError::CandidError(Box::new(e)))
}

/// The message of the [`AgentError::InvalidHttpResponse`] error for a 206 response to a request
/// without a `Range` header whose `Content-Range` header is not covered by its verification, e.g.
/// one verified with response verification v1, which certifies only the body. The rest of the
/// asset is not fetched for such a response, since its range cannot be trusted.
pub const UNCERTIFIED_CONTENT_RANGE_ERROR: &str =
    "Content-Range header of 206 response is not covered by response verification";

/// Returns the body of `response`, following its callback streaming strategy if it has one.
///
/// If `max_verified_body_size` is set, a streamed body is collected until it ends or exceeds
/// that many bytes. A body that ends within the limit is returned as a full body
/// (`Either::Right`), so it can be verified. Otherwise, or if no limit is set, the body is
/// returned as a stream (`Either::Left`) that starts with the bytes collected so far and
/// cannot be verified. An error is returned if the body does not end within the limit on
/// callbacks while it is collected, since no callbacks would be left to stream the rest of it.
/// If the streamed body does not end within the callbacks left, the stream fails rather than
/// ending as if the body were complete.
///
/// Every callback made, to collect the body or to stream it, is counted in `callbacks`.
pub async fn get_body_and_streaming_body(
    agent: &Agent,
    response: &AgentResponseAny,
    max_verified_body_size: Option<usize>,
    callbacks: &StreamingCallbackCount,
) -> Result<HttpGatewayResponseBody, AgentError> {
    get_body_and_streaming_body_with_callback_limit(
        agent,
        &response.body,
        response.streaming_strategy.clone(),
        max_verified_body_size,
        None,
        callbacks,
    )
    .await
}

/// Same as [`get_body_and_streaming_body`], but if `max_verified_callbacks` is set, a streamed
/// body is collected with at most that many callbacks: one that does not end within them is
/// returned as a stream that cannot be verified, like one that exceeds `max_verified_body_size`.
///
/// `body` and `streaming_strategy` are those of the response. The streaming token is moved into
/// the stream of chunks, which is the only place it is kept.
pub(crate) async fn get_body_and_streaming_body_with_callback_limit(
    agent: &Agent,
    body: &[u8],
    streaming_strategy: Option<StreamingStrategy<Token, HttpRequestStreamingCallbackAny>>,
    max_verified_body_size: Option<usize>,
    max_verified_callbacks: Option<usize>,
    callbacks: &StreamingCallbackCount,
) -> Result<HttpGatewayResponseBody, AgentError> {
    // if we already have the full body, we can return it early
    let Some(StreamingStrategy::Callback(callback_strategy)) = streaming_strategy else {
        return Ok(HttpGatewayResponseBody::Right(Full::from(body.to_vec())));
    };

    let mut body = body.to_vec();
    // The same stream collects the body and, if it is not collected in full, streams the rest,
    // so the callbacks made to collect it count towards the limit for the whole stream.
    let mut chunks = create_stream(
        agent.clone(),
        callback_strategy.callback,
        Some(callback_strategy.token),
        MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT,
        callbacks.clone(),
    )
    .boxed();

    if let Some(max_body_size) = max_verified_body_size {
        let mut callback_count = 0;
        let mut has_more_chunks = true;
        let max_callbacks = max_verified_callbacks.unwrap_or(usize::MAX);
        while body.len() <= max_body_size && callback_count < max_callbacks {
            let Some((mut chunk, has_more)) = chunks.try_next().await? else {
                break;
            };
            callback_count += 1;
            body.append(&mut chunk);
            has_more_chunks = has_more;
        }

        // the whole body was collected within the limit,
        // return it as a standard response body so it will be verified
        if !has_more_chunks && body.len() <= max_body_size {
            return Ok(HttpGatewayResponseBody::Right(Full::from(body)));
        }

        // The last callback that the stream may make did not end the body: the stream would fail
        // right after the collected part, so reject it before anything is served
        if has_more_chunks && callback_count == MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT {
            return Err(callback_limit_exceeded());
        }
    }

    // fallback to uncertified streaming using what we've streamed so far as the initial body
    Ok(HttpGatewayResponseBody::Left(create_body_stream(
        chunks, body,
    )))
}

fn create_body_stream(
    chunks: impl Stream<Item = Result<(Vec<u8>, bool), AgentError>> + Send + 'static,
    initial_body: Vec<u8>,
) -> ResponseBodyStream {
    let chunks_stream = chunks.map_ok(|(body, _)| body);

    let body_stream = stream::once(async move { Ok(initial_body) })
        .chain(chunks_stream)
        .map(|x| async move { x })
        .buffered(STREAM_CALLBACK_BUFFER);

    ResponseBodyStream::new(Box::pin(chunks_to_frames(body_stream)))
}

/// Converts a stream of body chunks into a stream of DATA frames, skipping empty chunks.
///
/// The end of the body is signalled by the end of the stream, not by a DATA frame, so an empty
/// DATA frame carries no information. Over HTTP/2 it would be sent as an empty DATA frame without
/// the END_STREAM flag, so no empty DATA frames are emitted at all.
///
/// This must be applied after the limit on the number of calls made to the canister, so that
/// skipped chunks still count towards it.
fn chunks_to_frames<S>(chunks: S) -> impl Stream<Item = ResponseBodyStreamItem>
where
    S: Stream<Item = Result<Vec<u8>, AgentError>>,
{
    chunks
        .try_filter(|body| future::ready(!body.is_empty()))
        .map_ok(|body| Frame::data(Bytes::from(body)))
}

/// The error for a streamed body that does not end within the limit on callbacks for one
/// response.
fn callback_limit_exceeded() -> AgentError {
    AgentError::InvalidHttpResponse(format!(
        "Streamed response body does not end within \
        {MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT} callbacks, the limit for one response"
    ))
}

/// Streams the chunks that the callbacks return, starting with `token`, with at most
/// `max_callback_count` callbacks, and counts every callback made in `callbacks`. Each chunk comes
/// with whether the body goes on after it. Only the stream keeps the token for the next callback.
/// Fails if the body does not end within these callbacks, rather than ending as if it were
/// complete.
fn create_stream(
    agent: Agent,
    callback: HttpRequestStreamingCallbackAny,
    token: Option<Token>,
    max_callback_count: usize,
    callbacks: StreamingCallbackCount,
) -> impl Stream<Item = Result<(Vec<u8>, bool), AgentError>> {
    futures::stream::try_unfold(
        (agent, callback, token, max_callback_count, callbacks),
        |(agent, callback, token, remaining_calls, callbacks)| async move {
            let Some(token) = token else {
                return Ok(None);
            };
            if remaining_calls == 0 {
                return Err(callback_limit_exceeded());
            }

            callbacks.increment();
            let canister = HttpRequestCanister::create(&agent, callback.0.principal);
            let reply = canister
                .http_request_stream_callback(&callback.0.method, token)
                .call_raw()
                .await?;
            let (StreamingCallbackHttpResponse { body, token },) = decode_reply(&reply)?;
            Ok(Some((
                (body, token.is_some()),
                (agent, callback, token, remaining_calls - 1, callbacks),
            )))
        },
    )
}

#[derive(Clone, Debug)]
struct StreamState<'a> {
    pub http_request: HttpRequest<'a>,
    pub canister_id: Principal,
    pub total_length: usize,
    pub fetched_length: usize,
    pub skip_verification: bool,
    /// The lowest response verification version accepted for the chunks.
    pub min_verification_version: u8,
    /// The number of calls that can still be made to fetch further chunks.
    pub remaining_calls: usize,
    /// The representation of the asset that the first chunk belongs to (see
    /// [get_representation]), which every further chunk must belong to as well.
    pub representation: Vec<(String, String)>,
}

/// The headers that identify the representation of an asset that a chunk belongs to.
const REPRESENTATION_HEADERS: [&str; 4] =
    ["Content-Encoding", "Content-Type", "ETag", "Last-Modified"];

/// Returns the representation of an asset that a chunk with `trusted_headers` belongs to: its
/// [REPRESENTATION_HEADERS], with lowercase names, in the order of [REPRESENTATION_HEADERS].
///
/// Fails if the chunk has more than one of any of these headers. Certification does not cover
/// the order of headers, so their value would be ambiguous: clients may take the first or the
/// last `Content-Type`, and several `Content-Encoding` headers are an ordered list of codings.
///
/// `trusted_headers` must only contain headers covered by the verification of the chunk (see
/// [get_206_trusted_headers]), so that chunks that certify different values for these headers
/// cannot be stitched together.
///
/// Chunks are only told apart by what they certify. A strong `ETag` identifies the bytes of one
/// version of an asset, so chunks that certify the same one belong to the same version. Without
/// one, chunks of two versions of an asset that have the same length, and certify the same
/// values for the other headers or none of them, can still be stitched together. An `ETag` is
/// not required, since that would reject every asset served in chunks without one, such as
/// those of the `ic-asset-certification` crate unless an `ETag` header is configured for them.
fn get_representation(
    trusted_headers: &[HeaderField<'static>],
) -> Result<Vec<(String, String)>, AgentError> {
    let mut representation = vec![];
    for header in REPRESENTATION_HEADERS {
        let mut values = trusted_headers
            .iter()
            .filter(|HeaderField(name, _)| name.eq_ignore_ascii_case(header))
            .map(|HeaderField(_, value)| value.to_string());
        match (values.next(), values.next()) {
            (Some(value), None) => representation.push((header.to_ascii_lowercase(), value)),
            (None, _) => {}
            (Some(_), Some(_)) => {
                return Err(AgentError::InvalidHttpResponse(format!(
                    "multiple {header} headers in 206 response"
                )))
            }
        }
    }
    Ok(representation)
}

/// Turns the first chunk of a 206 response into a streaming body of the whole asset.
///
/// The first chunk must already be verified, and `response_headers` must only contain
/// headers covered by its verification (see [get_206_trusted_headers]).
pub(crate) async fn get_206_stream_response_body_and_total_length(
    agent: &Agent,
    http_request: HttpRequest<'static>,
    canister_id: Principal,
    response_headers: &Vec<HeaderField<'static>>,
    response_206_body: HttpGatewayResponseBody,
    skip_verification: bool,
    min_verification_version: u8,
) -> Result<(HttpGatewayResponseBody, usize), AgentError> {
    let HttpGatewayResponseBody::Right(body) = response_206_body else {
        return Err(AgentError::InvalidHttpResponse(
            "Expected full 206 response".to_string(),
        ));
    };
    // The expect below should never panic because `Either::Right` will always have a full body
    let streamed_body = body
        .collect()
        .await
        .expect("missing streamed chunk body")
        .to_bytes()
        .to_vec();
    let stream_state = StreamState {
        min_verification_version,
        ..get_initial_stream_state(
            http_request,
            canister_id,
            response_headers,
            streamed_body.len(),
            skip_verification,
        )?
    };
    let content_length = stream_state.total_length;

    let body_stream = create_206_body_stream(agent.clone(), stream_state, streamed_body);
    Ok((HttpGatewayResponseBody::Left(body_stream), content_length))
}

#[derive(Debug)]
struct ContentRangeValues {
    pub range_begin: usize,
    pub range_end: usize,
    pub total_length: usize,
}

fn parse_content_range_header_str(
    content_range_str: &str,
) -> Result<ContentRangeValues, AgentError> {
    // expected format: `bytes 21010-47021/47022`
    let str_value = content_range_str.trim();
    if !str_value.starts_with("bytes ") {
        return Err(AgentError::InvalidHttpResponse(format!(
            "Invalid Content-Range header '{}'",
            content_range_str
        )));
    }
    let str_value = str_value.trim_start_matches("bytes ");

    let str_value_parts = str_value.split('-').collect::<Vec<_>>();
    if str_value_parts.len() != 2 {
        return Err(AgentError::InvalidHttpResponse(format!(
            "Invalid bytes spec in Content-Range header '{}'",
            content_range_str
        )));
    }
    let range_begin = str_value_parts[0].parse::<usize>().map_err(|e| {
        AgentError::InvalidHttpResponse(format!(
            "Invalid range_begin in '{}': {}",
            content_range_str, e
        ))
    })?;

    let other_value_parts = str_value_parts[1].split('/').collect::<Vec<_>>();
    if other_value_parts.len() != 2 {
        return Err(AgentError::InvalidHttpResponse(format!(
            "Invalid bytes spec in Content-Range header '{}'",
            content_range_str
        )));
    }
    let range_end = other_value_parts[0].parse::<usize>().map_err(|e| {
        AgentError::InvalidHttpResponse(format!(
            "Invalid range_end in '{}': {}",
            content_range_str, e
        ))
    })?;
    let total_length = other_value_parts[1].parse::<usize>().map_err(|e| {
        AgentError::InvalidHttpResponse(format!(
            "Invalid total_length in '{}': {}",
            content_range_str, e
        ))
    })?;

    let rv = ContentRangeValues {
        range_begin,
        range_end,
        total_length,
    };
    if rv.range_begin > rv.range_end
        || rv.range_begin >= rv.total_length
        || rv.range_end >= rv.total_length
    {
        Err(AgentError::InvalidHttpResponse(format!(
            "inconsistent Content-Range header {}: {:?}",
            content_range_str, rv
        )))
    } else {
        Ok(rv)
    }
}

/// Returns the headers of a 206 response that can be trusted to stitch it with other chunks.
///
/// If the response was not verified (`verification_info` is `None`), these are the received headers.
/// Otherwise, these are only the headers certified with response verification v2 or later:
/// v1 certifies neither the status code nor the headers, and v2 may skip certification
/// or certify only some headers.
pub(crate) fn get_206_trusted_headers(
    response_headers: &[HeaderField<'static>],
    verification_info: Option<&VerificationInfo>,
) -> Vec<HeaderField<'static>> {
    match verification_info {
        None => response_headers.to_vec(),
        Some(VerificationInfo {
            verification_version,
            response: Some(response),
        }) if *verification_version >= 2 => response
            .headers
            .iter()
            .map(|(name, value)| HeaderField(name.clone().into(), value.clone().into()))
            .collect(),
        Some(_) => vec![],
    }
}

fn get_content_range_header_str(
    response_headers: &Vec<HeaderField<'static>>,
) -> Result<String, AgentError> {
    let mut values = response_headers
        .iter()
        .filter(|HeaderField(name, _)| {
            name.eq_ignore_ascii_case(http::header::CONTENT_RANGE.as_ref())
        })
        .map(|HeaderField(_, value)| value.to_string());
    match (values.next(), values.next()) {
        (Some(value), None) => Ok(value),
        (None, _) => Err(AgentError::InvalidHttpResponse(
            "missing Content-Range header in 206 response".to_string(),
        )),
        // Certification does not cover the order of headers, so the range would be ambiguous.
        (Some(_), Some(_)) => Err(AgentError::InvalidHttpResponse(
            "multiple Content-Range headers in 206 response".to_string(),
        )),
    }
}

/// Returns whether the Content-Range header of a 206 response is covered by its verification.
pub(crate) fn is_content_range_trusted(
    response_headers: &Vec<HeaderField<'static>>,
    verification_info: Option<&VerificationInfo>,
) -> Result<bool, AgentError> {
    let content_range = get_content_range_header_str(response_headers)?;
    let trusted_headers = get_206_trusted_headers(response_headers, verification_info);
    Ok(get_content_range_header_str(&trusted_headers).is_ok_and(|value| value == content_range))
}

fn get_content_range_values(
    response_headers: &Vec<HeaderField<'static>>,
    fetched_length: usize,
    body_length: usize,
) -> Result<ContentRangeValues, AgentError> {
    let str_value = get_content_range_header_str(response_headers)?;
    let range_values = parse_content_range_header_str(&str_value)?;

    if range_values.range_begin > fetched_length {
        return Err(AgentError::InvalidHttpResponse(format!(
            "chunk out-of-order: range_begin={} is larger than expected begin={} ",
            range_values.range_begin, fetched_length
        )));
    }
    if range_values.range_end < fetched_length {
        return Err(AgentError::InvalidHttpResponse(format!(
            "chunk out-of-order: range_end={} is smaller than length fetched so far={} ",
            range_values.range_end, fetched_length
        )));
    }
    // The Content-Range header is controlled by the canister, so it must match the body,
    // otherwise the offsets computed from it cannot be used to slice the body.
    // `parse_content_range_header_str` guarantees that `range_begin <= range_end`.
    let range_length = range_values.range_end - range_values.range_begin + 1;
    if body_length != range_length {
        return Err(AgentError::InvalidHttpResponse(format!(
            "Content-Range header {} does not match body length={}",
            str_value, body_length
        )));
    }
    // Every byte of a chunk must be new: overlapping chunks would let the canister make the
    // gateway fetch and verify a full chunk for every (possibly single) byte delivered.
    if range_values.range_begin < fetched_length {
        return Err(AgentError::InvalidHttpResponse(format!(
            "chunk overlaps already fetched data: range_begin={} is smaller than expected begin={}",
            range_values.range_begin, fetched_length
        )));
    }
    Ok(range_values)
}

/// Checks that the rest of the asset can be fetched within `remaining_calls` calls if every
/// further chunk is at least as large as this one.
///
/// This is a conservative policy: later chunks could be larger. But a stream of chunks that are
/// too small for the rest of the asset would be cut off by the limit on the number of calls,
/// so it is rejected as soon as a chunk is too small.
fn check_chunk_length(
    range_values: &ContentRangeValues,
    remaining_calls: usize,
) -> Result<(), AgentError> {
    // `parse_content_range_header_str` guarantees that `range_begin <= range_end < total_length`.
    let chunk_length = range_values.range_end - range_values.range_begin + 1;
    let remaining_length = range_values.total_length - range_values.range_end - 1;
    if remaining_length > chunk_length.saturating_mul(remaining_calls) {
        return Err(AgentError::InvalidHttpResponse(format!(
            "chunk length={} is too small to fetch the remaining {} bytes within {} calls \
            with chunks that are not larger",
            chunk_length, remaining_length, remaining_calls
        )));
    }
    Ok(())
}

fn get_initial_stream_state<'a>(
    http_request: HttpRequest<'a>,
    canister_id: Principal,
    response_headers: &Vec<HeaderField<'static>>,
    initial_body_length: usize,
    skip_verification: bool,
) -> Result<StreamState<'a>, AgentError> {
    let range_values = get_content_range_values(response_headers, 0, initial_body_length)?;
    // The initial body counts towards the limit on the number of calls for the stream.
    let remaining_calls = MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT - 1;
    check_chunk_length(&range_values, remaining_calls)?;

    Ok(StreamState {
        http_request,
        canister_id,
        total_length: range_values.total_length,
        fetched_length: range_values
            .range_end
            .saturating_sub(range_values.range_begin)
            + 1,
        skip_verification,
        min_verification_version: MIN_VERIFICATION_VERSION,
        remaining_calls,
        representation: get_representation(response_headers)?,
    })
}

fn create_206_body_stream(
    agent: Agent,
    stream_state: StreamState<'static>,
    initial_body: Vec<u8>,
) -> ResponseBodyStream {
    // Request further chunks only if the initial body does not already cover the whole asset.
    let maybe_stream_state =
        (stream_state.fetched_length < stream_state.total_length).then_some(stream_state);
    let chunks_stream = create_206_stream(agent, maybe_stream_state).map_ok(|(body, _)| body);

    let body_stream = stream::once(async move { Ok(initial_body) })
        .chain(chunks_stream)
        .take(MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT)
        .map(|x| async move { x })
        .buffered(STREAM_CALLBACK_BUFFER);

    ResponseBodyStream::new(Box::pin(chunks_to_frames(body_stream)))
}

fn create_206_stream(
    agent: Agent,
    maybe_stream_state: Option<StreamState>,
) -> impl Stream<Item = Result<(Vec<u8>, Option<StreamState>), AgentError>> {
    futures::stream::try_unfold(
        (agent, maybe_stream_state),
        |(agent, maybe_stream_state)| async move {
            let Some(stream_state) = maybe_stream_state else {
                return Ok(None);
            };
            let canister = HttpRequestCanister::create(&agent, stream_state.canister_id);
            let next_chunk_begin = stream_state.fetched_length;

            let range_header = ("Range".to_string(), format!("bytes={}-", next_chunk_begin));
            let mut updated_headers = stream_state.http_request.headers().to_vec();
            updated_headers.push(range_header.clone());
            let headers = updated_headers
                .iter()
                .map(|(name, value)| HeaderField(name.into(), value.into()))
                .collect::<Vec<HeaderField>>()
                .into_iter();
            let query_result = canister
                .http_request(
                    &stream_state.http_request.method(),
                    &stream_state.http_request.url(),
                    headers,
                    &stream_state.http_request.body(),
                    Some(&u16::from(MAX_VERIFICATION_VERSION)),
                )
                .call_raw()
                .await
                .and_then(|reply| decode_reply::<(AgentResponseAny,)>(&reply));
            let agent_response = match query_result {
                Ok((response,)) => response,
                Err(e) => return Err(e),
            };
            // Only a 206 response without a streaming strategy can be a chunk, so check this
            // before parsing its Content-Range header.
            if agent_response.streaming_strategy.is_some() {
                return Err(AgentError::InvalidHttpResponse(
                    "unexpected StreamingStrategy".to_string(),
                ));
            }
            // A chunk is checked like any other response, though its headers are not returned.
            if !stream_state.skip_verification {
                check_certificate_expression_header(&agent_response.headers)?;
            }

            if agent_response.status_code != StatusCode::PARTIAL_CONTENT.as_u16() {
                return Err(AgentError::InvalidHttpResponse(format!(
                    "unexpected status code {} for a chunk starting at {}",
                    agent_response.status_code, stream_state.fetched_length
                )));
            }
            let range_values = get_content_range_values(
                &agent_response.headers,
                stream_state.fetched_length,
                agent_response.body.len(),
            )?;
            if range_values.total_length != stream_state.total_length {
                return Err(AgentError::InvalidHttpResponse(format!(
                    "chunk total_length={} differs from the initial total_length={}",
                    range_values.total_length, stream_state.total_length
                )));
            }
            let remaining_calls = stream_state.remaining_calls.saturating_sub(1);
            check_chunk_length(&range_values, remaining_calls)?;
            let new_bytes_begin = stream_state
                .fetched_length
                .saturating_sub(range_values.range_begin);
            let chunk_length = range_values
                .range_end
                .saturating_sub(stream_state.fetched_length)
                + 1;
            let current_fetched_length = stream_state.fetched_length + chunk_length;
            // Verify the chunk from the range response.
            let response = HttpResponse::builder()
                .with_status_code(StatusCode::PARTIAL_CONTENT)
                .with_headers(
                    agent_response
                        .headers
                        .iter()
                        .map(|HeaderField(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                )
                .with_body(agent_response.body.clone())
                .build();
            let mut http_request = stream_state.http_request.clone();
            http_request.headers_mut().push(range_header);
            let validation_result = validate(
                &agent,
                &stream_state.canister_id,
                http_request,
                response,
                stream_state.skip_verification,
                stream_state.min_verification_version,
            )
            .await;

            let verification_info = validation_result.map_err(|e| {
                AgentError::InvalidHttpResponse(format!(
                    "CertificateVerificationFailed for a chunk starting at {}, error: {}",
                    stream_state.fetched_length, e
                ))
            })?;
            // The Content-Range header used above must be covered by the verification of the chunk.
            if !is_content_range_trusted(&agent_response.headers, verification_info.as_ref())? {
                return Err(AgentError::InvalidHttpResponse(format!(
                    "uncertified Content-Range header for a chunk starting at {}",
                    stream_state.fetched_length
                )));
            }
            // So must the representation of the asset that the chunk belongs to, which must be the
            // one of the first chunk: otherwise the stitched body could mix chunks of different
            // versions or encodings of the asset.
            let trusted_headers =
                get_206_trusted_headers(&agent_response.headers, verification_info.as_ref());
            if get_representation(&trusted_headers)? != stream_state.representation {
                return Err(AgentError::InvalidHttpResponse(format!(
                    "chunk starting at {} belongs to another representation of the asset",
                    stream_state.fetched_length
                )));
            }
            let Some(new_bytes) = agent_response.body.get(new_bytes_begin..) else {
                return Err(AgentError::InvalidHttpResponse(format!(
                    "chunk starting at {} is shorter than expected",
                    stream_state.fetched_length
                )));
            };
            let maybe_new_state = if current_fetched_length < stream_state.total_length {
                Some(StreamState {
                    fetched_length: current_fetched_length,
                    remaining_calls,
                    ..stream_state
                })
            } else {
                None
            };
            Ok(Some((
                (new_bytes.to_vec(), maybe_new_state.clone()),
                (agent, maybe_new_state),
            )))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;
    use candid::{CandidType, Encode, Nat};
    use std::borrow::Cow;

    #[test]
    fn should_decode_asset_canister_token() {
        #[derive(CandidType)]
        struct AssetToken {
            key: String,
            content_encoding: String,
            index: Nat,
            sha256: Option<Vec<u8>>,
        }
        // The body has a fixed type, so it does not count towards the quota of the token.
        let body = vec![0xab; 3 * MAX_STREAMING_TOKEN_DECODING_COST];
        let reply = Encode!(&StreamingCallbackHttpResponse {
            body: body.clone(),
            token: Some(AssetToken {
                key: format!("/{}", "a".repeat(1000)),
                content_encoding: "gzip".to_string(),
                index: Nat::from(1_000_000u32),
                sha256: Some(vec![0; 32]),
            }),
        })
        .unwrap();

        let (response,) = decode_reply::<(StreamingCallbackHttpResponse,)>(&reply).unwrap();
        assert_eq!(response.body, body);
        assert!(response.token.is_some());
    }

    #[test]
    fn should_count_fields_that_are_not_part_of_the_interface() {
        #[derive(CandidType)]
        struct ReplyWithExtraField {
            status_code: u16,
            headers: Vec<HeaderField<'static>>,
            body: Vec<u8>,
            extra: Vec<u8>,
        }
        let reply = |extra_length| {
            Encode!(&ReplyWithExtraField {
                status_code: 200,
                headers: vec![],
                body: vec![0; 3 * MAX_STREAMING_TOKEN_DECODING_COST],
                extra: vec![0; extra_length],
            })
            .unwrap()
        };

        // The body, which has a fixed type, is not counted, whatever its size.
        let (response,) = decode_reply::<(AgentResponseAny,)>(&reply(100)).unwrap();
        assert_eq!(response.body.len(), 3 * MAX_STREAMING_TOKEN_DECODING_COST);
        assert!(response.streaming_strategy.is_none());

        assert_matches!(
            decode_reply::<(AgentResponseAny,)>(&reply(MAX_STREAMING_TOKEN_DECODING_COST)),
            Err(e) if format!("{e:?}").contains("Skipping cost exceeds the limit")
        );
    }

    #[test]
    fn should_not_include_reply_in_decoding_error() {
        const BODY_LENGTH: usize = 100_000;
        // a reply with a large body that is rejected for its token
        let oversized_token = Encode!(&StreamingCallbackHttpResponse {
            body: vec![0xab; BODY_LENGTH],
            token: Some(vec![(); 1_000_000]),
        })
        .unwrap();
        // and one that is not a reply at all
        let malformed = [b"DIDL".to_vec(), vec![0xab; BODY_LENGTH]].concat();

        for reply in [oversized_token, malformed] {
            assert!(reply.len() > BODY_LENGTH);
            let error = decode_reply::<(StreamingCallbackHttpResponse,)>(&reply).unwrap_err();
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(text.len() < 2_000, "error of {} bytes", text.len());
            }
        }
    }

    #[test]
    fn should_not_copy_remaining_arguments_for_each_option_of_token() {
        use crate::test_utils::allocated_bytes;
        use ic_utils::interfaces::http_request::{CallbackStrategy, HttpRequestStreamingCallback};

        /// Options nested in each other.
        #[derive(CandidType)]
        struct Nested(Option<Box<Nested>>);
        const DEPTH: usize = 100;
        const ARGUMENTS: usize = 100_000;

        let mut token = Nested(None);
        for _ in 0..DEPTH {
            token = Nested(Some(Box::new(token)));
        }
        let response = AgentResponse::<Nested, HttpRequestStreamingCallback<Nested>> {
            status_code: 200,
            headers: vec![],
            body: vec![],
            streaming_strategy: Some(StreamingStrategy::Callback(CallbackStrategy {
                callback: HttpRequestStreamingCallback(
                    candid::Func {
                        principal: Principal::anonymous(),
                        method: "callback".to_string(),
                    },
                    std::marker::PhantomData,
                ),
                token,
            })),
            upgrade: None,
        };
        // The reply has many more arguments, which take one byte each: candid 0.10.35 copied
        // the list of the arguments left to decode for each option that it decoded.
        let mut builder = candid::ser::IDLBuilder::new();
        builder.arg(&response).unwrap();
        for _ in 0..ARGUMENTS {
            builder.arg(&()).unwrap();
        }
        let reply = builder.serialize_to_vec().unwrap();
        assert!(reply.len() < 2 * ARGUMENTS);

        let (_, allocated) = allocated_bytes(|| decode_reply::<(AgentResponseAny,)>(&reply));

        // at most one list of the arguments, not one for each option: that took 174 MB
        assert!(allocated < 20_000_000, "allocated {allocated} bytes");
    }

    #[test]
    fn should_not_decode_token_with_many_values_of_no_size() {
        // a million values that take no bytes on the wire
        let reply = Encode!(&StreamingCallbackHttpResponse {
            body: vec![],
            token: Some(vec![(); 1_000_000]),
        })
        .unwrap();
        assert!(reply.len() < 100);

        assert_matches!(
            decode_reply::<(StreamingCallbackHttpResponse,)>(&reply),
            Err(e) if format!("{e:?}").contains("Skipping cost exceeds the limit")
        );
    }

    #[test]
    fn should_parse_content_range_header_str() {
        let header_values = [
            ContentRangeValues {
                range_begin: 0,
                range_end: 0,
                total_length: 1,
            },
            ContentRangeValues {
                range_begin: 100,
                range_end: 2000,
                total_length: 3000,
            },
            ContentRangeValues {
                range_begin: 10_000,
                range_end: 300_000,
                total_length: 500_000,
            },
        ];
        for v in header_values {
            let input = format!("bytes {}-{}/{}", v.range_begin, v.range_end, v.total_length);
            let result = parse_content_range_header_str(&input);
            let output = result.unwrap_or_else(|_| panic!("failed parsing '{}'", input));
            assert_eq!(v.range_begin, output.range_begin);
            assert_eq!(v.range_end, output.range_end);
            assert_eq!(v.total_length, output.total_length);
        }
    }

    #[test]
    fn should_fail_parse_content_range_header_str_on_malformed_input() {
        let malformed_inputs = [
            "byte 1-2/3",
            "bites 2-4/8",
            "bytes 100-200/asdf",
            "bytes 12345",
            "something else",
            "bytes dead-beef/123456",
        ];
        for input in malformed_inputs {
            let result = parse_content_range_header_str(input);
            assert_matches!(result, Err(e) if format!("{}", e).contains("Invalid "));
        }
    }

    #[test]
    fn should_fail_parse_content_range_header_str_on_inconsistent_input() {
        let inconsistent_inputs = ["bytes 100-200/190", "bytes 200-150/400", "bytes 100-110/40"];
        for input in inconsistent_inputs {
            let result = parse_content_range_header_str(input);
            assert_matches!(result, Err(e) if format!("{}", e).contains("inconsistent Content-Range header"));
        }
    }

    #[test]
    fn should_get_initial_stream_state() {
        let http_request = HttpRequest::get("http://example.com/some_file")
            .with_headers(vec![("Xyz".to_string(), "some value".to_string())])
            .with_body(vec![42])
            .build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        let response_headers = vec![HeaderField(
            Cow::from("Content-Range"),
            Cow::from("bytes 0-2/10"), // fetched 3 bytes, total length is 10
        )];
        let skip_verification = false;
        let state = get_initial_stream_state(
            http_request.clone(),
            canister_id,
            &response_headers,
            3,
            skip_verification,
        )
        .expect("failed constructing StreamState");
        assert_eq!(state.http_request, http_request);
        assert_eq!(state.canister_id, canister_id);
        assert_eq!(state.fetched_length, 3);
        assert_eq!(state.total_length, 10);
        assert_eq!(state.skip_verification, skip_verification);
        assert_eq!(
            state.remaining_calls,
            MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT - 1
        );
    }

    #[test]
    fn should_fail_get_initial_stream_state_without_content_range_header() {
        let http_request = HttpRequest::get("http://example.com/some_file")
            .with_headers(vec![("Xyz".to_string(), "some value".to_string())])
            .with_body(vec![42])
            .build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        let response_headers = vec![HeaderField(
            Cow::from("other header"),
            Cow::from("other value"),
        )];
        let result =
            get_initial_stream_state(http_request, canister_id, &response_headers, 3, false);
        assert_matches!(result, Err(e) if format!("{}", e).contains("missing Content-Range header"));
    }

    #[test]
    fn should_fail_get_initial_stream_state_with_malformed_content_range_header() {
        let http_request = HttpRequest::get("http://example.com/some_file")
            .with_headers(vec![("Xyz".to_string(), "some value".to_string())])
            .with_body(vec![42])
            .build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        let response_headers = vec![HeaderField(
            Cow::from("Content-Range"),
            Cow::from("bytes 42/10"),
        )];
        let result =
            get_initial_stream_state(http_request, canister_id, &response_headers, 3, false);
        assert_matches!(result, Err(e) if format!("{}", e).contains("Invalid bytes spec in Content-Range header"));
    }

    #[test]
    fn should_fail_get_initial_stream_state_with_inconsistent_content_range_header() {
        let http_request = HttpRequest::get("http://example.com/some_file")
            .with_headers(vec![("Xyz".to_string(), "some value".to_string())])
            .with_body(vec![42])
            .build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        let response_headers = vec![HeaderField(
            Cow::from("Content-Range"),
            Cow::from("bytes 40-100/90"),
        )];
        let result =
            get_initial_stream_state(http_request, canister_id, &response_headers, 61, false);
        assert_matches!(result, Err(e) if format!("{}", e).contains("inconsistent Content-Range header"));
    }

    #[test]
    fn should_fail_get_initial_stream_state_with_body_length_mismatch() {
        let http_request = HttpRequest::get("http://example.com/some_file").build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        let response_headers = vec![HeaderField(
            Cow::from("Content-Range"),
            Cow::from("bytes 0-99/1000"), // claims 100 bytes
        )];
        for body_length in [0, 10, 99, 101] {
            let result = get_initial_stream_state(
                http_request.clone(),
                canister_id,
                &response_headers,
                body_length,
                false,
            );
            assert_matches!(result, Err(e) if format!("{}", e).contains("does not match body length"));
        }
    }

    fn content_range_headers(value: &str) -> Vec<HeaderField<'static>> {
        vec![HeaderField(
            Cow::from("Content-Range"),
            Cow::from(value.to_string()),
        )]
    }

    #[test]
    fn should_get_content_range_values_when_body_length_matches() {
        // (Content-Range, fetched_length, body_length)
        let inputs = [
            ("bytes 0-9/1000", 0, 10),
            ("bytes 100-149/1000", 100, 50),
            ("bytes 999-999/1000", 999, 1),
        ];
        for (header, fetched_length, body_length) in inputs {
            let result = get_content_range_values(
                &content_range_headers(header),
                fetched_length,
                body_length,
            );
            assert!(
                result.is_ok(),
                "unexpected error for '{header}': {result:?}"
            );
        }
    }

    #[test]
    fn should_fail_get_content_range_values_with_body_length_mismatch() {
        // (Content-Range, fetched_length, body_length)
        let inputs = [
            // The header claims a range starting before the already fetched bytes,
            // but the body is too short to contain them.
            ("bytes 0-149/1000", 100, 10),
            ("bytes 0-20/1000", 10, 5),
            ("bytes 90-149/1000", 100, 5),
            ("bytes 100-149/1000", 100, 0),
            ("bytes 100-149/1000", 100, 49),
            ("bytes 100-149/1000", 100, 51),
        ];
        for (header, fetched_length, body_length) in inputs {
            let result = get_content_range_values(
                &content_range_headers(header),
                fetched_length,
                body_length,
            );
            assert_matches!(result, Err(e) if format!("{}", e).contains("does not match body length"));
        }
    }

    #[test]
    fn should_fail_get_content_range_values_with_overlapping_chunk() {
        // (Content-Range, fetched_length, body_length)
        let inputs = [
            ("bytes 90-149/1000", 100, 60),
            ("bytes 0-100/1000", 100, 101),
            // a maximum-size chunk that contributes a single new byte
            ("bytes 0-1999999/1000000000", 1999999, 2000000),
        ];
        for (header, fetched_length, body_length) in inputs {
            let result = get_content_range_values(
                &content_range_headers(header),
                fetched_length,
                body_length,
            );
            assert_matches!(result, Err(e) if format!("{}", e).contains("chunk overlaps already fetched data"));
        }
    }

    fn check_chunk_length_for(header: &str, remaining_calls: usize) -> Result<(), AgentError> {
        check_chunk_length(&parse_content_range_header_str(header)?, remaining_calls)
    }

    #[test]
    fn should_accept_chunks_that_can_reach_total_length() {
        let max_calls = MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT - 1;
        // (Content-Range, remaining_calls)
        let inputs = [
            ("bytes 0-9/1000", max_calls),
            ("bytes 0-0/1000", max_calls), // just large enough to reach the total within the limit
            ("bytes 4999-4999/5000", 0),   // the last chunk may be small
            ("bytes 10-19/50", 3),         // just large enough for the remaining calls
            // uneven chunks: a small chunk is fine if little is left to fetch
            ("bytes 0-998/1001", max_calls),
            ("bytes 999-999/1001", max_calls - 1),
        ];
        for (header, remaining_calls) in inputs {
            let result = check_chunk_length_for(header, remaining_calls);
            assert!(
                result.is_ok(),
                "unexpected error for '{header}': {result:?}"
            );
        }
    }

    #[test]
    fn should_fail_check_chunk_length_with_unreachable_total_length() {
        let max_calls = MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT - 1;
        // (Content-Range, remaining_calls)
        let inputs = [
            ("bytes 0-0/1001", max_calls),
            ("bytes 100-100/1000000", max_calls),
            ("bytes 0-999/2000000", max_calls),
            ("bytes 10-19/51", 3),
            ("bytes 10-10/1000", 0),
        ];
        for (header, remaining_calls) in inputs {
            let result = check_chunk_length_for(header, remaining_calls);
            assert_matches!(result, Err(e) if format!("{}", e).contains("is too small to fetch"));
        }
    }

    #[test]
    fn should_fail_get_initial_stream_state_with_unreachable_total_length() {
        let http_request = HttpRequest::get("http://example.com/some_file").build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

        let result = get_initial_stream_state(
            http_request,
            canister_id,
            &content_range_headers("bytes 0-0/1001"),
            1,
            false,
        );

        assert_matches!(result, Err(e) if format!("{}", e).contains("is too small to fetch"));
    }

    fn verification_info(
        verification_version: u16,
        certified_headers: Option<Vec<(&str, &str)>>,
    ) -> VerificationInfo {
        VerificationInfo {
            verification_version,
            response: certified_headers.map(|headers| {
                ic_response_verification::types::VerifiedResponse {
                    status_code: (verification_version >= 2).then_some(206),
                    headers: headers
                        .into_iter()
                        .map(|(name, value)| (name.to_string(), value.to_string()))
                        .collect(),
                    body: vec![1, 2, 3],
                }
            }),
        }
    }

    #[test]
    fn should_use_received_content_range_header_without_verification() {
        let http_request = HttpRequest::get("http://example.com/some_file").build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        let trusted_headers = get_206_trusted_headers(&content_range_headers("bytes 0-2/10"), None);
        let state = get_initial_stream_state(http_request, canister_id, &trusted_headers, 3, true)
            .expect("failed constructing StreamState");
        assert_eq!(state.fetched_length, 3);
        assert_eq!(state.total_length, 10);
    }

    #[test]
    fn should_only_use_certified_content_range_header() {
        let http_request = HttpRequest::get("http://example.com/some_file").build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        // The received Content-Range header claims a larger total length than the certified one.
        let received_headers = content_range_headers("bytes 0-2/10");
        let info = verification_info(
            2,
            Some(vec![
                ("content-range", "bytes 0-2/3"),
                ("content-type", "text/plain"),
            ]),
        );
        let trusted_headers = get_206_trusted_headers(&received_headers, Some(&info));
        let state = get_initial_stream_state(http_request, canister_id, &trusted_headers, 3, false)
            .expect("failed constructing StreamState");
        assert_eq!(state.fetched_length, 3);
        assert_eq!(state.total_length, 3);
    }

    #[test]
    fn should_fail_get_initial_stream_state_with_uncertified_content_range_header() {
        let http_request = HttpRequest::get("http://example.com/some_file").build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        let received_headers = content_range_headers("bytes 0-2/10");
        let infos = [
            // v1 certifies neither the status code nor the headers.
            verification_info(1, Some(vec![])),
            // v2, with certification skipped.
            verification_info(2, None),
            // v2, with the Content-Range header excluded from certification.
            verification_info(2, Some(vec![("content-type", "text/plain")])),
        ];
        for info in infos {
            let trusted_headers = get_206_trusted_headers(&received_headers, Some(&info));
            let result = get_initial_stream_state(
                http_request.clone(),
                canister_id,
                &trusted_headers,
                3,
                false,
            );
            assert_matches!(result, Err(e) if format!("{}", e).contains("missing Content-Range header"));
        }
    }

    #[tokio::test]
    async fn should_not_request_more_chunks_when_initial_body_is_complete() {
        // Any request to this agent would fail, so the stream must not make one.
        let agent = Agent::builder()
            .with_url("http://127.0.0.1:1")
            .build()
            .expect("failed building agent");
        let stream_state = StreamState {
            http_request: HttpRequest::get("http://example.com/some_file").build(),
            canister_id: Principal::from_slice(&[1, 2, 3, 4]),
            total_length: 3,
            fetched_length: 3,
            skip_verification: false,
            min_verification_version: MIN_VERIFICATION_VERSION,
            remaining_calls: MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT - 1,
            representation: vec![],
        };
        let frames = BodyExt::collect(create_206_body_stream(agent, stream_state, vec![1, 2, 3]))
            .await
            .expect("unexpected error in body stream")
            .to_bytes();
        assert_eq!(frames, Bytes::from_static(&[1, 2, 3]));
    }

    fn headers(headers: &[(&str, &str)]) -> Vec<HeaderField<'static>> {
        headers
            .iter()
            .map(|(name, value)| HeaderField(name.to_string().into(), value.to_string().into()))
            .collect()
    }

    #[test]
    fn should_get_representation_whatever_the_order_and_case_of_header_names() {
        let expected = vec![
            ("content-encoding".to_string(), "gzip, br".to_string()),
            ("content-type".to_string(), "text/plain".to_string()),
            ("etag".to_string(), "\"v1\"".to_string()),
            ("last-modified".to_string(), "some date".to_string()),
        ];
        let inputs = [
            headers(&[
                ("Content-Range", "bytes 0-2/6"),
                ("ETag", "\"v1\""),
                ("Last-Modified", "some date"),
                ("Content-Encoding", "gzip, br"),
                ("Content-Type", "text/plain"),
                ("Cache-Control", "no-cache"),
            ]),
            headers(&[
                ("content-type", "text/plain"),
                ("CONTENT-ENCODING", "gzip, br"),
                ("last-modified", "some date"),
                ("etag", "\"v1\""),
            ]),
        ];
        for input in inputs {
            assert_matches!(get_representation(&input), Ok(v) if v == expected);
        }
        assert_matches!(get_representation(&content_range_headers("bytes 0-2/6")), Ok(v) if v.is_empty());
    }

    #[test]
    fn should_fail_get_representation_with_multiple_headers_of_the_same_name() {
        // Either order of the headers has the same certification, but e.g. another list of
        // codings, or another content type for a client that takes the first one.
        let inputs = [
            (("Content-Encoding", "gzip"), ("content-encoding", "br")),
            (("content-encoding", "br"), ("Content-Encoding", "gzip")),
            (("Content-Encoding", "gzip"), ("Content-Encoding", "gzip")),
            (
                ("Content-Type", "text/html"),
                ("content-type", "text/plain"),
            ),
            (
                ("content-type", "text/plain"),
                ("Content-Type", "text/html"),
            ),
            (("ETag", "\"v1\""), ("etag", "\"v2\"")),
            (
                ("Last-Modified", "some date"),
                ("LAST-MODIFIED", "other date"),
            ),
        ];
        for (first, second) in inputs {
            let input = headers(&[("Content-Range", "bytes 0-2/6"), first, second]);
            let result = get_representation(&input);
            let error = format!("multiple {} headers", first.0.to_ascii_lowercase());
            assert_matches!(
                result,
                Err(e) if e.to_string().to_ascii_lowercase().contains(&error),
                "{first:?}"
            );
        }
    }

    #[test]
    fn should_fail_get_initial_stream_state_with_multiple_content_encoding_headers() {
        let http_request = HttpRequest::get("http://example.com/some_file").build();
        let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
        let trusted_headers = headers(&[
            ("Content-Range", "bytes 0-2/10"),
            ("Content-Encoding", "gzip"),
            ("Content-Encoding", "br"),
        ]);
        let result = get_initial_stream_state(http_request, canister_id, &trusted_headers, 3, true);
        assert_matches!(result, Err(e) if e.to_string().contains("multiple Content-Encoding headers"));
    }

    #[test]
    fn should_fail_get_content_range_values_with_multiple_content_range_headers() {
        let headers = vec![
            HeaderField(Cow::from("content-range"), Cow::from("bytes 0-2/3")),
            HeaderField(Cow::from("Content-Range"), Cow::from("bytes 0-2/6")),
        ];
        let result = get_content_range_values(&headers, 0, 3);
        assert_matches!(result, Err(e) if format!("{}", e).contains("multiple Content-Range headers"));
    }

    #[test]
    fn should_check_that_content_range_header_is_trusted() {
        let received_headers = content_range_headers("bytes 3-5/6");
        // (verification info, expected result)
        let inputs = [
            // verification was skipped
            (None, true),
            (
                Some(verification_info(
                    2,
                    Some(vec![("content-range", "bytes 3-5/6")]),
                )),
                true,
            ),
            // the certified value differs from the received one
            (
                Some(verification_info(
                    2,
                    Some(vec![("content-range", "bytes 0-5/6")]),
                )),
                false,
            ),
            // v1 certifies neither the status code nor the headers
            (Some(verification_info(1, Some(vec![]))), false),
            // v2, with certification skipped
            (Some(verification_info(2, None)), false),
            // v2, with the Content-Range header excluded from certification
            (
                Some(verification_info(
                    2,
                    Some(vec![("content-type", "text/plain")]),
                )),
                false,
            ),
        ];
        for (info, expected) in inputs {
            let result = is_content_range_trusted(&received_headers, info.as_ref());
            assert_matches!(result, Ok(trusted) if trusted == expected, "{info:?}");
        }
    }

    mod continuation {
        use super::*;
        use crate::test_utils::{encode_http_response, MockReplica, TestCertifier};
        use candid::Func;
        use ic_certification::{labeled, leaf};
        use ic_http_certification::{
            DefaultCelBuilder, DefaultCelExpression, DefaultResponseCertification,
        };
        use ic_utils::interfaces::http_request::{CallbackStrategy, HttpRequestStreamingCallback};
        use std::marker::PhantomData;
        use std::sync::atomic::Ordering;

        const CONTENT_RANGE: &str = "bytes 3-5/6";

        /// How the chunk that the replica returns is certified.
        enum Certification {
            None,
            V1,
            V2(DefaultResponseCertification<'static>),
            V2Skip,
        }

        /// Streams an asset of 6 bytes whose first 3 bytes were already fetched, while the
        /// replica answers the request for the remaining bytes with the given chunk.
        async fn stream_continuation(
            status_code: u16,
            certification: Certification,
            skip_verification: bool,
        ) -> (Vec<Result<Bytes, AgentError>>, usize) {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/some_file").build();
            let mut chunk = HttpResponse::builder()
                .with_status_code(StatusCode::from_u16(status_code).unwrap())
                .with_headers(vec![(
                    "Content-Range".to_string(),
                    CONTENT_RANGE.to_string(),
                )])
                .with_body(vec![4, 5, 6])
                .build();
            match certification {
                Certification::None => {}
                Certification::V1 => certifier.certify_v1("/some_file", &mut chunk),
                Certification::V2(response_certification) => {
                    let cel_expr = DefaultCelBuilder::response_only_certification()
                        .with_response_certification(response_certification)
                        .build();
                    let cel_expr = DefaultCelExpression::ResponseOnly(cel_expr);
                    certifier.certify_v2(&request, &mut chunk, &cel_expr);
                }
                Certification::V2Skip => {
                    certifier.certify_v2(&request, &mut chunk, &DefaultCelExpression::Skip)
                }
            }
            stream_encoded_continuation(&certifier, canister_id, chunk, skip_verification).await
        }

        /// Streams the second half of a 6-byte asset, which `chunk` is the reply for.
        async fn stream_encoded_continuation(
            certifier: &TestCertifier,
            canister_id: Principal,
            chunk: HttpResponse<'static>,
            skip_verification: bool,
        ) -> (Vec<Result<Bytes, AgentError>>, usize) {
            stream_continuation_of(certifier, canister_id, chunk, skip_verification, vec![]).await
        }

        /// Streams the second half of a 6-byte asset, which `chunk` is the reply for, after a
        /// first half that belongs to `representation`.
        async fn stream_continuation_of(
            certifier: &TestCertifier,
            canister_id: Principal,
            chunk: HttpResponse<'static>,
            skip_verification: bool,
            representation: Vec<(String, String)>,
        ) -> (Vec<Result<Bytes, AgentError>>, usize) {
            let reply = encode_http_response(&chunk);
            stream_continuation_reply(
                certifier,
                canister_id,
                reply,
                skip_verification,
                representation,
            )
            .await
        }

        /// Streams the second half of a 6-byte asset, for which the replica answers with the
        /// candid-encoded `reply`, after a first half that belongs to `representation`.
        async fn stream_continuation_reply(
            certifier: &TestCertifier,
            canister_id: Principal,
            reply: Vec<u8>,
            skip_verification: bool,
            representation: Vec<(String, String)>,
        ) -> (Vec<Result<Bytes, AgentError>>, usize) {
            let replica = MockReplica::new(move |_| reply.clone());

            let stream_state = StreamState {
                http_request: HttpRequest::get("/some_file").build(),
                canister_id,
                total_length: 6,
                fetched_length: 3,
                skip_verification,
                min_verification_version: MIN_VERIFICATION_VERSION,
                remaining_calls: MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT - 1,
                representation,
            };
            let agent = replica.agent(certifier.root_key());
            let chunks = create_206_body_stream(agent, stream_state, vec![1, 2, 3])
                .into_data_stream()
                .collect::<Vec<_>>()
                .await;
            (chunks, replica.calls.load(Ordering::SeqCst))
        }

        /// Streams, without verification, an asset that the replica splits into chunks of
        /// `chunk_lengths` bytes, starting from the first chunk.
        async fn stream_chunked_asset(
            chunk_lengths: &[usize],
        ) -> (Vec<u8>, Result<Vec<Bytes>, AgentError>, usize) {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let total_length = chunk_lengths.iter().sum::<usize>();
            let asset = (0..total_length).map(|i| i as u8).collect::<Vec<_>>();
            // the length of the chunk that starts at each offset
            let mut chunk_lengths_by_begin = std::collections::HashMap::new();
            let mut begin = 0;
            for length in chunk_lengths {
                chunk_lengths_by_begin.insert(begin, *length);
                begin += length;
            }

            let replica = {
                let asset = asset.clone();
                MockReplica::new(move |query| {
                    let range = query
                        .windows(6)
                        .position(|w| w == b"bytes=")
                        .expect("missing Range header");
                    let begin = query[range + 6..]
                        .iter()
                        .take_while(|b| b.is_ascii_digit())
                        .fold(0, |n, b| n * 10 + usize::from(b - b'0'));
                    let length = chunk_lengths_by_begin[&begin];
                    let chunk = HttpResponse::builder()
                        .with_status_code(StatusCode::PARTIAL_CONTENT)
                        .with_headers(vec![(
                            "Content-Range".to_string(),
                            format!("bytes {}-{}/{}", begin, begin + length - 1, asset.len()),
                        )])
                        .with_body(asset[begin..begin + length].to_vec())
                        .build();
                    encode_http_response(&chunk)
                })
            };

            let first_length = chunk_lengths[0];
            let first_content_range = format!("bytes 0-{}/{}", first_length - 1, total_length);
            let result = match get_initial_stream_state(
                HttpRequest::get("/some_file").build(),
                canister_id,
                &content_range_headers(&first_content_range),
                first_length,
                true,
            ) {
                Err(e) => Err(e),
                Ok(stream_state) => {
                    let agent = replica.agent(TestCertifier::new(canister_id).root_key());
                    create_206_body_stream(agent, stream_state, asset[..first_length].to_vec())
                        .into_data_stream()
                        .try_collect::<Vec<_>>()
                        .await
                }
            };
            (asset, result, replica.calls.load(Ordering::SeqCst))
        }

        #[tokio::test]
        async fn should_stream_chunks_until_the_last_call() {
            let inputs = [
                // the last chunk is fetched with the last call allowed
                vec![1; MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT],
                // uneven chunks
                vec![999, 1, 1],
            ];
            for chunk_lengths in inputs {
                let (asset, result, calls) = stream_chunked_asset(&chunk_lengths).await;

                let chunks = result.expect("unexpected error in body stream");
                assert_eq!(chunks.concat(), asset);
                assert_eq!(calls, chunk_lengths.len() - 1);
            }
        }

        #[tokio::test]
        async fn should_reject_chunk_too_small_for_the_remaining_calls() {
            let inputs = [
                // the initial chunk is large enough, but the next one is not
                vec![5000, 1, 4999],
                // the remaining calls decrease with every call: 1000 bytes are left after the
                // first chunk, which 1-byte chunks could only fetch without the first call
                [vec![2], vec![1; 1000]].concat(),
            ];
            for chunk_lengths in inputs {
                let (_, result, calls) = stream_chunked_asset(&chunk_lengths).await;

                assert_matches!(result, Err(e) if e.to_string().contains("is too small to fetch"));
                assert_eq!(calls, 1);
            }
        }

        fn assert_stitched(chunks: &[Result<Bytes, AgentError>]) {
            assert_matches!(chunks, [Ok(first), Ok(second)]
                if first[..] == [1, 2, 3] && second[..] == [4, 5, 6]);
        }

        fn assert_rejected(chunks: &[Result<Bytes, AgentError>], error: &str) {
            assert_matches!(chunks, [Ok(first), Err(e)]
                if first[..] == [1, 2, 3] && e.to_string().contains(error), "{chunks:?}");
        }

        #[tokio::test]
        async fn should_stitch_continuation_if_verification_is_skipped() {
            let (chunks, calls) = stream_continuation(206, Certification::None, true).await;

            assert_stitched(&chunks);
            assert_eq!(calls, 1);
        }

        #[tokio::test]
        async fn should_stitch_continuation_with_certified_content_range_header() {
            let certifications = [
                DefaultResponseCertification::certified_response_headers(vec!["content-range"]),
                DefaultResponseCertification::response_header_exclusions(vec![]),
            ];
            for response_certification in certifications {
                let (chunks, calls) =
                    stream_continuation(206, Certification::V2(response_certification), false)
                        .await;

                assert_stitched(&chunks);
                assert_eq!(calls, 1);
            }
        }

        #[tokio::test]
        async fn should_reject_continuation_with_uncertified_content_range_header() {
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
                let (chunks, calls) = stream_continuation(206, certification, false).await;

                assert_rejected(&chunks, "uncertified Content-Range header");
                assert_eq!(calls, 1);
            }
        }

        #[tokio::test]
        async fn should_reject_continuation_with_too_large_token() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            // A streaming token of a million values that take no bytes on the wire.
            let reply = Encode!(
                &AgentResponse::<Vec<()>, HttpRequestStreamingCallback<Vec<()>>> {
                    status_code: 206,
                    headers: content_range_headers(CONTENT_RANGE),
                    body: vec![4, 5, 6],
                    streaming_strategy: Some(StreamingStrategy::Callback(CallbackStrategy {
                        callback: HttpRequestStreamingCallback(
                            Func {
                                principal: canister_id,
                                method: "callback".to_string(),
                            },
                            PhantomData,
                        ),
                        token: vec![(); 1_000_000],
                    })),
                    upgrade: None,
                }
            )
            .unwrap();
            assert!(reply.len() < 200);

            for skip_verification in [true, false] {
                let (chunks, calls) = stream_continuation_reply(
                    &certifier,
                    canister_id,
                    reply.clone(),
                    skip_verification,
                    vec![],
                )
                .await;

                // The reply is rejected while it is decoded, not for its streaming strategy.
                assert_matches!(&chunks[..], [Ok(first), Err(e)]
                    if first[..] == [1, 2, 3]
                        && format!("{e:?}").contains("Skipping cost exceeds the limit"),
                    "{chunks:?}");
                assert_eq!(calls, 1);
            }
        }

        #[tokio::test]
        async fn should_reject_v1_continuation_if_canister_supports_v2() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let mut chunk = HttpResponse::builder()
                .with_status_code(StatusCode::PARTIAL_CONTENT)
                .with_headers(vec![(
                    "Content-Range".to_string(),
                    CONTENT_RANGE.to_string(),
                )])
                .with_body(vec![4, 5, 6])
                .build();
            certifier.certify_v1("/some_file", &mut chunk);
            let chunk = encode_http_response(&chunk);
            let replica = MockReplica::with_read_state_reply(
                move |_| chunk.clone(),
                |canister_id| {
                    TestCertifier::new(canister_id).read_state_reply(labeled(
                        "supported_certificate_versions",
                        leaf(b"1,2".to_vec()),
                    ))
                },
            );

            let stream_state = StreamState {
                http_request: HttpRequest::get("/some_file").build(),
                canister_id,
                total_length: 6,
                fetched_length: 3,
                skip_verification: false,
                min_verification_version: MIN_VERIFICATION_VERSION,
                remaining_calls: MAX_HTTP_REQUEST_STREAM_CALLBACK_CALL_COUNT - 1,
                representation: vec![],
            };
            let agent = replica.agent(certifier.root_key());
            let chunks = create_206_body_stream(agent, stream_state, vec![1, 2, 3])
                .into_data_stream()
                .collect::<Vec<_>>()
                .await;

            assert_rejected(&chunks, "lower than the minimum requested version 2");
        }

        #[tokio::test]
        async fn should_reject_v1_continuation_below_min_verification_version() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let mut chunk = HttpResponse::builder()
                .with_status_code(StatusCode::PARTIAL_CONTENT)
                .with_headers(vec![(
                    "Content-Range".to_string(),
                    CONTENT_RANGE.to_string(),
                )])
                .with_body(vec![4, 5, 6])
                .build();
            certifier.certify_v1("/some_file", &mut chunk);
            let chunk = encode_http_response(&chunk);
            // The canister has no metadata, so a v1 chunk is only rejected for its version if
            // the minimum version of the stream is the one given for the first chunk.
            let inputs = [
                (MIN_VERIFICATION_VERSION, "uncertified Content-Range header"),
                (
                    2,
                    "The requested verification version 1 is lower than the minimum requested \
                    version 2",
                ),
            ];
            for (min_verification_version, error) in inputs {
                let chunk = chunk.clone();
                let replica = MockReplica::new(move |_| chunk.clone());
                let agent = replica.agent(certifier.root_key());

                let result = get_206_stream_response_body_and_total_length(
                    &agent,
                    HttpRequest::get("/some_file").build(),
                    canister_id,
                    &content_range_headers("bytes 0-2/6"),
                    HttpGatewayResponseBody::Right(Full::from(vec![1, 2, 3])),
                    false,
                    min_verification_version,
                )
                .await;

                let Ok((HttpGatewayResponseBody::Left(body), 6)) = result else {
                    panic!("failed to stream the first chunk of 6 bytes");
                };
                let chunks = body.into_data_stream().collect::<Vec<_>>().await;
                assert_rejected(&chunks, error);
                assert_eq!(replica.calls.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        async fn should_only_stitch_continuation_of_the_same_representation() {
            const DATE: &str = "Mon, 01 Jan 2024 00:00:00 GMT";
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/some_file").build();
            let cel_expr = DefaultCelExpression::ResponseOnly(
                DefaultCelBuilder::response_only_certification()
                    .with_response_certification(
                        DefaultResponseCertification::response_header_exclusions(vec![]),
                    )
                    .build(),
            );
            type Headers = &'static [(&'static str, &'static str)];
            let first_chunk: Headers = &[
                ("Content-Encoding", "gzip"),
                ("Content-Type", "text/plain"),
                ("ETag", "\"v1\""),
                ("Last-Modified", DATE),
            ];
            // the representation headers of the first chunk and of the second one, and whether
            // they belong to the same representation
            let inputs: [(Headers, Headers, bool); 12] = [
                (first_chunk, first_chunk, true),
                (
                    first_chunk,
                    &[
                        ("last-modified", DATE),
                        ("etag", "\"v1\""),
                        ("CONTENT-TYPE", "text/plain"),
                        ("content-encoding", "gzip"),
                    ],
                    true,
                ),
                (&[], &[], true),
                // another encoding, type or version
                (
                    first_chunk,
                    &[
                        ("Content-Encoding", "br"),
                        ("Content-Type", "text/plain"),
                        ("ETag", "\"v1\""),
                        ("Last-Modified", DATE),
                    ],
                    false,
                ),
                (
                    first_chunk,
                    &[
                        ("Content-Encoding", "gzip"),
                        ("Content-Type", "text/html"),
                        ("ETag", "\"v1\""),
                        ("Last-Modified", DATE),
                    ],
                    false,
                ),
                (
                    first_chunk,
                    &[
                        ("Content-Encoding", "gzip"),
                        ("Content-Type", "text/plain"),
                        ("ETag", "\"v2\""),
                        ("Last-Modified", DATE),
                    ],
                    false,
                ),
                (
                    first_chunk,
                    &[
                        ("Content-Encoding", "gzip"),
                        ("Content-Type", "text/plain"),
                        ("ETag", "\"v1\""),
                        ("Last-Modified", "Tue, 02 Jan 2024 00:00:00 GMT"),
                    ],
                    false,
                ),
                // a header that only one of the chunks has
                (
                    first_chunk,
                    &[
                        ("Content-Type", "text/plain"),
                        ("ETag", "\"v1\""),
                        ("Last-Modified", DATE),
                    ],
                    false,
                ),
                (first_chunk, &[], false),
                (&[], &[("Content-Encoding", "gzip")], false),
                (&[], &[("ETag", "\"v1\"")], false),
                (
                    &[("Content-Encoding", "gzip")],
                    &[("Content-Encoding", "gzip"), ("ETag", "\"v1\"")],
                    false,
                ),
            ];

            for (first_headers, second_headers, is_same) in inputs {
                let representation = get_representation(&headers(first_headers)).unwrap();
                let chunk = HttpResponse::builder()
                    .with_status_code(StatusCode::PARTIAL_CONTENT)
                    .with_headers(
                        [("Content-Range", CONTENT_RANGE)]
                            .iter()
                            .chain(second_headers)
                            .map(|(name, value)| (name.to_string(), value.to_string()))
                            .collect(),
                    )
                    .with_body(vec![4, 5, 6])
                    .build();
                for skip_verification in [true, false] {
                    let mut chunk = chunk.clone();
                    if !skip_verification {
                        certifier.certify_v2(&request, &mut chunk, &cel_expr);
                    }
                    let (chunks, calls) = stream_continuation_of(
                        &certifier,
                        canister_id,
                        chunk,
                        skip_verification,
                        representation.clone(),
                    )
                    .await;

                    if is_same {
                        assert_stitched(&chunks);
                    } else {
                        assert_rejected(&chunks, "belongs to another representation");
                    }
                    assert_eq!(calls, 1);
                }
            }
        }

        #[tokio::test]
        async fn should_reject_continuation_with_multiple_content_encoding_headers() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/some_file").build();
            let cel_expr = DefaultCelExpression::ResponseOnly(
                DefaultCelBuilder::response_only_certification()
                    .with_response_certification(
                        DefaultResponseCertification::response_header_exclusions(vec![]),
                    )
                    .build(),
            );
            let chunk = HttpResponse::builder()
                .with_status_code(StatusCode::PARTIAL_CONTENT)
                .with_headers(vec![
                    ("Content-Range".to_string(), CONTENT_RANGE.to_string()),
                    ("Content-Encoding".to_string(), "gzip".to_string()),
                    ("Content-Encoding".to_string(), "br".to_string()),
                ])
                .with_body(vec![4, 5, 6])
                .build();

            for skip_verification in [true, false] {
                let mut chunk = chunk.clone();
                if !skip_verification {
                    certifier.certify_v2(&request, &mut chunk, &cel_expr);
                }
                let (chunks, calls) =
                    stream_encoded_continuation(&certifier, canister_id, chunk, skip_verification)
                        .await;

                assert_rejected(&chunks, "multiple Content-Encoding headers");
                assert_eq!(calls, 1);
            }
        }

        #[tokio::test]
        async fn should_reject_continuation_with_ambiguous_certificate_expression() {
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
            // a chunk that certifies its Content-Range header
            let mut chunk = HttpResponse::builder()
                .with_status_code(StatusCode::PARTIAL_CONTENT)
                .with_headers(vec![(
                    "Content-Range".to_string(),
                    CONTENT_RANGE.to_string(),
                )])
                .with_body(vec![4, 5, 6])
                .build();
            certifier.certify_v2(&request, &mut chunk, &cel_expr);
            // with a header that is not certified: another expression in front of the one that
            // is verified, or a Connection header that nominates it
            let inputs = [
                (
                    ("IC-CertificateExpression", "another expression"),
                    "multiple IC-CertificateExpression headers",
                ),
                (
                    ("Connection", "IC-CertificateExpression"),
                    "nominated by the Connection header",
                ),
            ];
            for ((name, value), error) in inputs {
                let headers = [
                    vec![(name.to_string(), value.to_string())],
                    chunk.headers().to_vec(),
                ]
                .concat();
                let chunk = HttpResponse::builder()
                    .with_status_code(StatusCode::PARTIAL_CONTENT)
                    .with_headers(headers)
                    .with_body(vec![4, 5, 6])
                    .build();

                let (chunks, calls) =
                    stream_encoded_continuation(&certifier, canister_id, chunk.clone(), false)
                        .await;
                assert_rejected(&chunks, error);
                assert_eq!(calls, 1);

                // nothing is checked if verification is skipped
                let (chunks, _) =
                    stream_encoded_continuation(&certifier, canister_id, chunk, true).await;
                assert_stitched(&chunks);
            }
        }

        #[tokio::test]
        async fn should_reject_continuation_with_unexpected_status_code() {
            for skip_verification in [true, false] {
                let (chunks, calls) =
                    stream_continuation(200, Certification::None, skip_verification).await;

                assert_rejected(&chunks, "unexpected status code 200");
                assert_eq!(calls, 1);
            }
        }

        #[tokio::test]
        async fn should_reject_continuation_with_unexpected_status_code_before_parsing_range() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            // a canister that ignores the Range header and returns the whole asset
            let chunk = HttpResponse::builder()
                .with_status_code(StatusCode::OK)
                .with_body(vec![1, 2, 3, 4, 5, 6])
                .build();

            for skip_verification in [true, false] {
                let (chunks, calls) = stream_encoded_continuation(
                    &certifier,
                    canister_id,
                    chunk.clone(),
                    skip_verification,
                )
                .await;

                assert_rejected(&chunks, "unexpected status code 200");
                assert_eq!(calls, 1);
            }
        }
    }

    fn collect_frames(chunks: Vec<Result<Vec<u8>, AgentError>>) -> Vec<ResponseBodyStreamItem> {
        futures::executor::block_on(chunks_to_frames(stream::iter(chunks)).collect::<Vec<_>>())
    }

    fn collect_frames_data(chunks: Vec<Result<Vec<u8>, AgentError>>) -> Vec<Bytes> {
        collect_frames(chunks)
            .into_iter()
            .map(|frame| {
                frame
                    .expect("unexpected error in body stream")
                    .into_data()
                    .expect("expected a DATA frame")
            })
            .collect()
    }

    #[test]
    fn should_skip_empty_chunks() {
        let data = collect_frames_data(vec![
            Ok(vec![]),
            Ok(vec![1, 2, 3]),
            Ok(vec![]),
            Ok(vec![]),
            Ok(vec![4, 5]),
            Ok(vec![]),
        ]);
        assert_eq!(
            data,
            vec![Bytes::from_static(&[1, 2, 3]), Bytes::from_static(&[4, 5])]
        );
    }

    #[test]
    fn should_yield_no_frames_for_empty_body() {
        let data = collect_frames_data(vec![Ok(vec![]), Ok(vec![])]);
        assert!(data.is_empty());
    }

    #[test]
    fn should_propagate_errors_when_skipping_empty_chunks() {
        let frames = collect_frames(vec![
            Ok(vec![1]),
            Ok(vec![]),
            Err(AgentError::InvalidHttpResponse("boom".to_string())),
        ]);
        assert_eq!(frames.len(), 2);
        assert_matches!(&frames[0], Ok(frame) if frame.data_ref() == Some(&Bytes::from_static(&[1])));
        assert_matches!(&frames[1], Err(AgentError::InvalidHttpResponse(msg)) if msg == "boom");
    }
}
