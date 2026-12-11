use super::validate;
use crate::{
    get_206_stream_response_body_and_total_length, get_206_trusted_headers,
    get_body_and_streaming_body, AgentResponseAny, CanisterRequest, CanisterResponse,
    HttpGatewayError, HttpGatewayResponse, HttpGatewayResponseBody, HttpGatewayResponseMetadata,
    HttpGatewayResult, ACCEPT_ENCODING_HEADER_NAME, CACHE_HEADER_NAME,
};
use candid::Principal;
use http::header as http_header;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Either, Full};
use ic_agent::{
    agent::{RejectCode, RejectResponse},
    Agent, AgentError,
};
use ic_http_certification::{HttpRequest, HttpResponse};
use ic_response_verification::MAX_VERIFICATION_VERSION;
use ic_utils::{
    call::{AsyncCall, SyncCall},
    interfaces::{
        http_request::{HeaderField, StreamingStrategy},
        HttpRequestCanister,
    },
};

fn create_err_response(status_code: StatusCode, msg: &str) -> CanisterResponse {
    let mut response = Response::new(HttpGatewayResponseBody::Right(Full::from(
        msg.as_bytes().to_vec(),
    )));
    *response.status_mut() = status_code;

    response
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
                                header_value: String::from_utf8_lossy(value.as_bytes()).to_string(),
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
) -> HttpGatewayResponse {
    let http_request = match convert_request(request) {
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
                    internal_error: Some(e),
                },
            }
        }
    };

    let canister = HttpRequestCanister::create(agent, canister_id);
    let mut is_range_request = false;
    let header_fields = http_request
        .headers()
        .iter()
        .filter(|(name, _)| name != "x-request-id")
        .map(|(name, value)| {
            if name.eq_ignore_ascii_case(ACCEPT_ENCODING_HEADER_NAME) {
                let mut encodings = value.split(',').map(|s| s.trim()).collect::<Vec<_>>();
                if !encodings.iter().any(|s| s.eq_ignore_ascii_case("identity")) {
                    encodings.push("identity");
                };

                let value = encodings.join(", ");
                return HeaderField(name.into(), value.into());
            } else if name.eq_ignore_ascii_case(http_header::RANGE.as_ref())
                || name.eq_ignore_ascii_case(http_header::IF_RANGE.as_ref())
            {
                is_range_request = true;
            }

            HeaderField(name.into(), value.into())
        })
        .collect::<Vec<HeaderField>>()
        .into_iter();

    let query_result = canister
        .http_request_custom(
            http_request.method().as_str(),
            http_request.url(),
            header_fields.clone(),
            http_request.body(),
            Some(&u16::from(MAX_VERIFICATION_VERSION)),
        )
        .call()
        .await;

    let agent_response = match query_result {
        Ok((response,)) => response,
        Err(e) => {
            return HttpGatewayResponse {
                canister_response: handle_agent_error(&e),
                metadata: HttpGatewayResponseMetadata {
                    upgraded_to_update_call: false,
                    response_verification_version: None,
                    internal_error: Some(e.into()),
                },
            };
        }
    };

    let is_update_call = agent_response.upgrade == Some(true);
    let agent_response: AgentResponseAny = if is_update_call {
        let update_result = canister
            .http_request_update_custom(
                http_request.method().as_str(),
                http_request.url(),
                header_fields.clone(),
                http_request.body(),
            )
            .call_and_wait()
            .await;

        match update_result {
            Ok((response,)) => response,
            Err(e) => {
                return HttpGatewayResponse {
                    canister_response: handle_agent_error(&e),
                    metadata: HttpGatewayResponseMetadata {
                        upgraded_to_update_call: true,
                        response_verification_version: None,
                        internal_error: Some(e.into()),
                    },
                };
            }
        }
    } else {
        agent_response
    };

    // Only the update call reply itself is certified. Streaming callbacks are fetched with
    // uncertified query calls, so they must not complete the body of an upgraded response
    // unless verification is explicitly skipped.
    if is_update_call
        && !skip_verification
        && matches!(
            agent_response.streaming_strategy,
            Some(StreamingStrategy::Callback(_))
        )
    {
        let e = AgentError::InvalidHttpResponse(
            "Streaming callbacks are not supported for responses to update calls".to_string(),
        );
        return HttpGatewayResponse {
            canister_response: create_err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Response verification failed: {}", e),
            ),
            metadata: HttpGatewayResponseMetadata {
                upgraded_to_update_call: true,
                response_verification_version: None,
                internal_error: Some(e.into()),
            },
        };
    }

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
        _ => get_body_and_streaming_body(agent, &agent_response).await,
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
                    internal_error: Some(e.into()),
                },
            }
        }
    };

    // There is no need to verify the response if the request was upgraded to an update call,
    // because the update call reply is certified and no streaming callbacks were made for it
    // (see above) unless verification is skipped.
    let validation_info = if !is_update_call {
        // Streamed bodies are only verified if they can be collected within a limited number of
        // callbacks. Verifying longer streams would require to join all the chunks and this could
        // cause memory issues and possibly create DOS attack vectors.
        let body = match &response_body {
            // this unwrap should never panic because `Either::Right` will always have a full body
            Either::Right(body) => body.clone().collect().await.unwrap().to_bytes().to_vec(),
            // The body is too long to be verified. Only skipping verification does not depend on
            // the body, so the initial body is used and the result is checked below.
            Either::Left(_) => agent_response.body.clone(),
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
        );

        match validation_result {
            Err(e) => {
                return HttpGatewayResponse {
                    canister_response: create_err_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Response verification failed: {}", e),
                    ),
                    metadata: HttpGatewayResponseMetadata {
                        upgraded_to_update_call: is_update_call,
                        response_verification_version: None,
                        internal_error: Some(e),
                    },
                };
            }
            Ok(validation_info) => {
                // A streamed body that is too long to be verified can only be served if
                // verification was skipped, either by the gateway or certifiably by the canister.
                let is_verification_skipped = validation_info
                    .as_ref()
                    .is_none_or(|info| info.verification_version >= 2 && info.response.is_none());
                if matches!(response_body, Either::Left(_)) && !is_verification_skipped {
                    let e = AgentError::InvalidHttpResponse(
                        "Streamed response body is too long to be verified".to_string(),
                    );
                    return HttpGatewayResponse {
                        canister_response: create_err_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("Response verification failed: {}", e),
                        ),
                        metadata: HttpGatewayResponseMetadata {
                            upgraded_to_update_call: is_update_call,
                            response_verification_version: None,
                            internal_error: Some(e.into()),
                        },
                    };
                }
                validation_info
            }
        }
    } else {
        None
    };

    let response_verification_version = validation_info.as_ref().map(|e| e.verification_version);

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
                    internal_error: Some(http::Error::from(e).into()),
                },
            }
        }
    };

    let mut response_builder = Response::builder().status(status_code);
    match &validation_info {
        // if there is no validation info, that means we've skipped verification,
        // this should only happen for raw domains or if the request was upgraded to an update call.
        None => {
            for HeaderField(name, value) in &agent_response.headers {
                response_builder = response_builder.header(name.as_ref(), value.as_ref());
            }
        }

        Some(validation_info) => {
            if validation_info.verification_version < 2 {
                // status codes are not certified in v1, reject known dangerous status codes
                if agent_response.status_code >= 300 && agent_response.status_code < 400 {
                    return HttpGatewayResponse {
                        canister_response: create_err_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Response verification v1 does not allow redirects",
                        ),
                        metadata: HttpGatewayResponseMetadata {
                            upgraded_to_update_call: is_update_call,
                            response_verification_version,
                            internal_error: None,
                        },
                    };
                }

                // headers are also not certified in v1, filter known dangerous headers
                for HeaderField(name, value) in &agent_response.headers {
                    if !name.eq_ignore_ascii_case(CACHE_HEADER_NAME) {
                        response_builder = response_builder.header(name.as_ref(), value.as_ref());
                    }
                }
            } else {
                match &validation_info.response {
                    // if there is no response, the canister has decided to certifiably skip verification,
                    // assume the developer knows what they're doing and return the response as-is
                    None => {
                        for HeaderField(name, value) in &agent_response.headers {
                            // If the request is not a range-request, but got range-response,
                            // do not copy "Content-Range" and "Content-Length" headers,
                            // as clients obtain the full asset via a streaming response.
                            if !is_range_request
                                && status_code == 206
                                && (name.eq_ignore_ascii_case(http_header::CONTENT_RANGE.as_ref())
                                    || name
                                        .eq_ignore_ascii_case(http_header::CONTENT_LENGTH.as_ref()))
                            {
                                // skip copying
                            } else {
                                response_builder =
                                    response_builder.header(name.as_ref(), value.as_ref());
                            }
                        }
                    }
                    // if there is a response, the canister has decided to certify some (but not necessarily all) headers,
                    // return only the certified headers
                    Some(certified_http_response) => {
                        for (name, value) in &certified_http_response.headers {
                            // If the request is not a range-request, but got range-response,
                            // do not copy "Content-Range" and "Content-Length" headers,
                            // as clients obtain the full asset via a streaming response.
                            if !is_range_request
                                && status_code == 206
                                && (name.eq_ignore_ascii_case(http_header::CONTENT_RANGE.as_ref())
                                    || name
                                        .eq_ignore_ascii_case(http_header::CONTENT_LENGTH.as_ref()))
                            {
                                // skip copying
                            } else {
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
        // Only a Content-Range header covered by the verification can be used for this.
        let (stream_response_body, content_length) =
            match get_206_stream_response_body_and_total_length(
                agent,
                http_request,
                canister_id,
                &get_206_trusted_headers(&agent_response.headers, validation_info.as_ref()),
                response_body,
                skip_verification,
            )
            .await
            {
                Ok((stream_response_body, content_length)) => {
                    (stream_response_body, content_length)
                }
                Err(e) => {
                    return HttpGatewayResponse {
                        canister_response: create_err_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("Failed to create streaming response: {}", e),
                        ),
                        metadata: HttpGatewayResponseMetadata {
                            upgraded_to_update_call: is_update_call,
                            response_verification_version,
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
        } => create_err_response(StatusCode::NOT_FOUND, reject_message),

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
        } => create_err_response(StatusCode::NOT_FOUND, reject_message),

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

    mod streaming {
        use super::*;
        use crate::test_utils::TestCertifier;
        use candid::{Encode, Func};
        use ic_agent::agent::HttpService;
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

        /// A replica that answers every query without signing it: `http_request` with a small
        /// response that uses a callback streaming strategy, and the callback with a new token
        /// for the first `callbacks_with_token` calls.
        #[derive(Debug)]
        struct MockReplica {
            callback_principal: Principal,
            callbacks_with_token: usize,
            callback_calls: AtomicUsize,
            status_code: u16,
            headers: Vec<(String, String)>,
        }

        impl MockReplica {
            fn reply(&self, url: &str, body: &[u8]) -> Vec<u8> {
                assert!(url.ends_with("/query"), "unexpected request to {url}");
                let is_callback = body
                    .windows(CALLBACK_METHOD.len())
                    .any(|w| w == CALLBACK_METHOD.as_bytes());

                if is_callback {
                    let calls = self.callback_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    Encode!(&StreamingCallbackHttpResponse::<String> {
                        body: vec![],
                        token: (calls <= self.callbacks_with_token).then(|| calls.to_string()),
                    })
                    .unwrap()
                } else {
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
                            streaming_strategy: Some(StreamingStrategy::Callback(
                                CallbackStrategy {
                                    callback: HttpRequestStreamingCallback(
                                        Func {
                                            principal: self.callback_principal,
                                            method: CALLBACK_METHOD.to_string(),
                                        },
                                        PhantomData,
                                    ),
                                    token: "0".to_string(),
                                }
                            )),
                            upgrade: None,
                        }
                    )
                    .unwrap()
                }
            }
        }

        /// Encodes `{"status": "replied", "reply": {"arg": arg}}` as CBOR.
        fn cbor_query_reply(arg: &[u8]) -> Vec<u8> {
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
                    let arg = self.reply(&request.uri().to_string(), request.body());
                    Ok(http::Response::new(Bytes::from(cbor_query_reply(&arg))))
                })
            }
        }

        async fn request_streamed_response(
            callback_principal: Principal,
            callbacks_with_token: usize,
            skip_verification: bool,
        ) -> (HttpGatewayResponse, usize) {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let replica = Arc::new(MockReplica {
                callback_principal,
                callbacks_with_token,
                callback_calls: AtomicUsize::new(0),
                status_code: 302,
                headers: vec![("Location".to_string(), "https://evil.com".to_string())],
            });
            let response = send_request(&replica, canister_id, None, skip_verification).await;
            (response, replica.callback_calls.load(Ordering::SeqCst))
        }

        async fn send_request(
            replica: &Arc<MockReplica>,
            canister_id: Principal,
            root_key: Option<Vec<u8>>,
            skip_verification: bool,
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

            process_request(&agent, request, canister_id, skip_verification).await
        }

        /// Requests, with verification, a response whose initial body is certified with `certify`
        /// and whose streamed body is too long to be verified.
        async fn request_certified_streamed_response(
            certify: impl FnOnce(&TestCertifier, &HttpRequest, &mut HttpResponse),
        ) -> (HttpGatewayResponse, usize) {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/").build();
            let mut response = HttpResponse::builder()
                .with_status_code(StatusCode::OK)
                .with_body(INITIAL_BODY)
                .build();
            certify(&certifier, &request, &mut response);

            let replica = Arc::new(MockReplica {
                callback_principal: canister_id,
                callbacks_with_token: 5,
                callback_calls: AtomicUsize::new(0),
                status_code: 200,
                headers: response.headers().to_vec(),
            });
            let response =
                send_request(&replica, canister_id, Some(certifier.root_key()), false).await;
            (response, replica.callback_calls.load(Ordering::SeqCst))
        }

        fn assert_rejected(response: &HttpGatewayResponse) {
            assert_eq!(
                response.canister_response.status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
            assert!(response.canister_response.headers().is_empty());
            assert!(response.metadata.internal_error.is_some());
            assert_eq!(response.metadata.response_verification_version, None);
        }

        #[tokio::test]
        async fn should_reject_streamed_body_too_long_to_be_verified() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            let (response, callback_calls) =
                request_streamed_response(canister_id, usize::MAX, false).await;

            assert_rejected(&response);
            assert_eq!(callback_calls, 4);
        }

        #[tokio::test]
        async fn should_reject_streaming_callback_to_another_canister() {
            let other_canister_id = Principal::from_slice(&[5, 6, 7, 8]);

            for skip_verification in [false, true] {
                let (response, callback_calls) =
                    request_streamed_response(other_canister_id, usize::MAX, skip_verification)
                        .await;

                assert_rejected(&response);
                assert_eq!(callback_calls, 0);
            }
        }

        #[tokio::test]
        async fn should_stream_unverified_body_if_verification_is_skipped() {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);

            let (response, _) = request_streamed_response(canister_id, 5, true).await;

            assert_eq!(response.canister_response.status(), StatusCode::FOUND);
            assert!(response.metadata.internal_error.is_none());
            let body = response
                .canister_response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(body, Bytes::from_static(INITIAL_BODY));
        }

        #[tokio::test]
        async fn should_reject_certified_streamed_body_too_long_to_be_verified() {
            for version in [1, 2] {
                let (response, callback_calls) =
                    request_certified_streamed_response(|certifier, request, response| {
                        if version == 1 {
                            certifier.certify_v1("/", response);
                        } else {
                            let cel_expr = DefaultCelBuilder::full_certification().build();
                            certifier.certify_v2(
                                request,
                                response,
                                &DefaultCelExpression::Full(cel_expr),
                            );
                        }
                    })
                    .await;

                assert_rejected(&response);
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(e) if e.to_string().contains("too long to be verified"),
                    "v{version}"
                );
                assert_eq!(callback_calls, 4);
            }
        }

        #[tokio::test]
        async fn should_stream_unverified_body_if_certification_is_skipped() {
            let (response, _) =
                request_certified_streamed_response(|certifier, request, response| {
                    certifier.certify_v2(request, response, &DefaultCelExpression::Skip)
                })
                .await;

            assert_eq!(response.canister_response.status(), StatusCode::OK);
            assert!(response.metadata.internal_error.is_none());
            assert_eq!(response.metadata.response_verification_version, Some(2));
            let body = response
                .canister_response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(body, Bytes::from_static(INITIAL_BODY));
        }
    }

    mod stitching {
        use super::*;
        use crate::test_utils::{encode_http_response, MockReplica, TestCertifier};
        use ic_http_certification::{
            DefaultCelBuilder, DefaultCelExpression, DefaultResponseCertification,
        };

        /// How the first chunk that the replica returns is certified.
        enum Certification {
            V1,
            V2(DefaultResponseCertification<'static>),
            V2Skip,
        }

        /// Requests, with verification, an asset of 6 bytes from a replica that answers with
        /// 206 responses of 3 bytes. The first chunk claims `content_range` and is certified
        /// with `certification`, the second chunk certifies its Content-Range header.
        async fn request_asset(
            content_range: &str,
            certification: Certification,
        ) -> HttpGatewayResponse {
            let canister_id = Principal::from_slice(&[1, 2, 3, 4]);
            let certifier = TestCertifier::new(canister_id);
            let request = HttpRequest::get("/some_file").build();
            let chunk = |content_range: &str, body: Vec<u8>| {
                HttpResponse::builder()
                    .with_status_code(StatusCode::PARTIAL_CONTENT)
                    .with_headers(vec![(
                        "Content-Range".to_string(),
                        content_range.to_string(),
                    )])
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
            let (first_chunk, second_chunk) = (
                encode_http_response(&first_chunk),
                encode_http_response(&second_chunk),
            );
            let replica = MockReplica::new(move |query| {
                let is_second_chunk_query = query.windows(8).any(|w| w == b"bytes=3-");
                if is_second_chunk_query {
                    second_chunk.clone()
                } else {
                    first_chunk.clone()
                }
            });

            let agent = replica.agent(certifier.root_key());
            let request = Request::builder()
                .uri("/some_file")
                .body(Bytes::new())
                .unwrap();
            process_request(&agent, request, canister_id, false).await
        }

        #[tokio::test]
        async fn should_stitch_chunks_with_certified_content_range_header() {
            let response = request_asset(
                "bytes 0-2/6",
                Certification::V2(DefaultResponseCertification::certified_response_headers(
                    vec!["content-range"],
                )),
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
                let response = request_asset("bytes 0-2/3", certification).await;

                assert_eq!(
                    response.canister_response.status(),
                    StatusCode::INTERNAL_SERVER_ERROR
                );
                assert_matches::assert_matches!(
                    &response.metadata.internal_error,
                    Some(e) if e.to_string().contains("not covered by response verification")
                );
            }
        }
    }
}
