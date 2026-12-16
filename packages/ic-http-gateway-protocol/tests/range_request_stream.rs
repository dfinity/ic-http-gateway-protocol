use assert_matches::assert_matches;
use bytes::Bytes;
use http::Request;
use http_body_util::BodyExt;
use ic_agent::hash_tree::Hash;
use ic_agent::Agent;
use ic_http_gateway_protocol::{
    HttpGatewayClient, HttpGatewayRequestArgs, HttpGatewayResponseMetadata,
};
use pocket_ic::PocketIcBuilder;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rstest::*;
use sha2::{Digest, Sha256};
use std::cmp::min;

mod utils;

const ASSET_CHUNK_SIZE: usize = 2_000_000;

const ONE_CHUNK_ASSET_LEN: usize = ASSET_CHUNK_SIZE;
const TWO_CHUNKS_ASSET_LEN: usize = ASSET_CHUNK_SIZE + 1;
const SIX_CHUNKS_ASSET_LEN: usize = 5 * ASSET_CHUNK_SIZE + 12;
const TEN_CHUNKS_ASSET_LEN: usize = 10 * ASSET_CHUNK_SIZE;

const ONE_CHUNK_ASSET_NAME: &str = "long_asset_one_chunk";
const TWO_CHUNKS_ASSET_NAME: &str = "long_asset_two_chunks";
const SIX_CHUNKS_ASSET_NAME: &str = "long_asset_six_chunks";
const TEN_CHUNKS_ASSET_NAME: &str = "long_asset_ten_chunks";

pub fn hash<T>(data: T) -> Hash
where
    T: AsRef<[u8]>,
{
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn long_asset_body(asset_name: &str) -> Vec<u8> {
    let asset_length = match asset_name {
        ONE_CHUNK_ASSET_NAME => ONE_CHUNK_ASSET_LEN,
        TWO_CHUNKS_ASSET_NAME => TWO_CHUNKS_ASSET_LEN,
        SIX_CHUNKS_ASSET_NAME => SIX_CHUNKS_ASSET_LEN,
        TEN_CHUNKS_ASSET_NAME => TEN_CHUNKS_ASSET_LEN,
        _ => ASSET_CHUNK_SIZE * 3 + 1,
    };
    let mut rng = ChaCha20Rng::from_seed(hash(asset_name));
    let mut body = vec![0u8; asset_length];
    rng.fill_bytes(&mut body);
    body
}

#[rstest]
#[case(TWO_CHUNKS_ASSET_NAME)]
#[case(SIX_CHUNKS_ASSET_NAME)]
#[case(TEN_CHUNKS_ASSET_NAME)]
fn test_long_asset_request_yields_entire_asset(#[case] asset_name: &str) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let wasm_bytes = rt.block_on(async { utils::load_custom_assets_wasm().await });

    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_application_subnet()
        .build();

    let canister_id = pic.create_canister();
    pic.add_cycles(canister_id, 2_000_000_000_000_000);
    pic.install_canister(canister_id, wasm_bytes, vec![], None);

    let url = pic.auto_progress();

    let agent = Agent::builder().with_url(url).build().unwrap();
    rt.block_on(async {
        agent.fetch_root_key().await.unwrap();
    });

    let http_gateway = HttpGatewayClient::builder()
        .with_agent(agent)
        .build()
        .unwrap();

    let response = rt.block_on(async {
        http_gateway
            .request(HttpGatewayRequestArgs {
                canister_id,
                canister_request: Request::builder()
                    .uri(format!("/{asset_name}"))
                    .body(Bytes::new())
                    .unwrap(),
            })
            .send()
            .await
    });

    let response_headers = response
        .canister_response
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
        .collect::<Vec<(&str, &str)>>();

    assert_eq!(response.canister_response.status(), 200);

    // check that the response contains the certificate headers
    assert!(
        contains_header("ic-certificate", response_headers.clone()),
        "response does not contain 'ic-certificate' header"
    );

    assert!(
        contains_header("ic-certificateexpression", response_headers.clone()),
        "response does not contain 'ic-certificateexpression' header"
    );

    // remove certificate headers before checking the certified headers
    let certified_headers: Vec<(&str, &str)> = response_headers
        .iter()
        .filter(|(key, _)| *key != "ic-certificate" && *key != "ic-certificateexpression")
        .cloned() // To convert from iterator of references to an iterator of owned values
        .collect();

    let expected_body = long_asset_body(asset_name);

    assert_eq!(
        certified_headers,
        vec![
            ("strict-transport-security", "max-age=31536000; includeSubDomains"),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "default-src 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests; block-all-mixed-content"),
            ("referrer-policy", "no-referrer"),
            ("permissions-policy", "accelerometer=(),ambient-light-sensor=(),autoplay=(),battery=(),camera=(),display-capture=(),document-domain=(),encrypted-media=(),fullscreen=(),gamepad=(),geolocation=(),gyroscope=(),layout-animations=(self),legacy-image-formats=(self),magnetometer=(),microphone=(),midi=(),oversized-images=(self),payment=(),picture-in-picture=(),publickey-credentials-get=(),speaker-selection=(),sync-xhr=(self),unoptimized-images=(self),unsized-media=(self),usb=(),screen-wake-lock=(),web-share=(),xr-spatial-tracking=()"),
            ("cross-origin-embedder-policy", "require-corp"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cache-control", "public, no-cache, no-store"),
            ("content-type", "application/octet-stream"),
            ("content-length", expected_body.len().to_string().as_str()),
        ]
    );

    rt.block_on(async {
        let body = response
            .canister_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();

        assert_eq!(body, expected_body);
    });

    assert_response_metadata(
        response.metadata,
        HttpGatewayResponseMetadata {
            upgraded_to_update_call: false,
            response_verification_version: Some(2),
            streamed_with_unverified_callbacks: false,
            streaming_callbacks: Default::default(),
            internal_error: None,
        },
    );
}

#[rstest]
#[case(TWO_CHUNKS_ASSET_NAME, 0)]
#[case(TWO_CHUNKS_ASSET_NAME, 1)]
#[case(SIX_CHUNKS_ASSET_NAME, 3)]
#[case(SIX_CHUNKS_ASSET_NAME, 5)]
fn test_corrupted_long_asset_request_fails(
    #[case] asset_name: &str,
    #[case] corrupted_chunk_index: usize,
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let wasm_bytes = rt.block_on(async { utils::load_custom_assets_wasm().await });

    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_application_subnet()
        .build();

    let canister_id = pic.create_canister();
    pic.add_cycles(canister_id, 2_000_000_000_000_000);
    pic.install_canister(canister_id, wasm_bytes, vec![], None);

    let url = pic.auto_progress();

    let agent = Agent::builder().with_url(url).build().unwrap();
    rt.block_on(async {
        agent.fetch_root_key().await.unwrap();
    });

    let http_gateway = HttpGatewayClient::builder()
        .with_agent(agent)
        .build()
        .unwrap();

    let response = rt.block_on(async {
        http_gateway
            .request(HttpGatewayRequestArgs {
                canister_id,
                canister_request: Request::builder()
                    .header(
                        "Test-CorruptChunkAtIndex",
                        corrupted_chunk_index.to_string(),
                    )
                    .uri(format!("/{asset_name}"))
                    .body(Bytes::new())
                    .unwrap(),
            })
            .send()
            .await
    });
    let expected_status = match corrupted_chunk_index {
        0 => 500,
        _ => 200,
    };
    assert_eq!(response.canister_response.status(), expected_status);
    rt.block_on(async {
        let body_result = response.canister_response.into_body().collect().await;
        if corrupted_chunk_index == 0 {
            // If the first chunk is corrupted, the status indicates the failure
            // and the full body contains the error message.
            assert_matches!(body_result,
                Ok(body) if format!("{:?}", body).contains(
                "Response verification failed: The hash of the request and response was not found in the tree")
            );
        } else {
            // If the first chunk is ok, but some other chunk is corrupted, the response has 200-status,
            // but fetching the full body fails with an error for the corrupted chunk.
            assert_matches!(body_result,
                Err(e) if e.to_string().contains(&format!(
                    "CertificateVerificationFailed for a chunk starting at {}",
                    ASSET_CHUNK_SIZE*corrupted_chunk_index))
            );
        }
    });
}

#[rstest]
#[case(TWO_CHUNKS_ASSET_NAME, 0)]
#[case(SIX_CHUNKS_ASSET_NAME, 0)]
#[case(SIX_CHUNKS_ASSET_NAME, 1)]
#[case(SIX_CHUNKS_ASSET_NAME, 3)]
fn test_long_asset_with_chunks_out_of_order_fails(
    #[case] asset_name: &str,
    #[case] chunk_to_swap: usize,
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let wasm_bytes = rt.block_on(async { utils::load_custom_assets_wasm().await });

    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_application_subnet()
        .build();

    let canister_id = pic.create_canister();
    pic.add_cycles(canister_id, 2_000_000_000_000_000);
    pic.install_canister(canister_id, wasm_bytes, vec![], None);

    let url = pic.auto_progress();

    let agent = Agent::builder().with_url(url).build().unwrap();
    rt.block_on(async {
        agent.fetch_root_key().await.unwrap();
    });

    let http_gateway = HttpGatewayClient::builder()
        .with_agent(agent)
        .build()
        .unwrap();

    let response = rt.block_on(async {
        http_gateway
            .request(HttpGatewayRequestArgs {
                canister_id,
                canister_request: Request::builder()
                    .header("Test-SwapChunkAtIndexWithNext", chunk_to_swap.to_string())
                    .uri(format!("/{asset_name}"))
                    .body(Bytes::new())
                    .unwrap(),
            })
            .send()
            .await
    });
    let expected_status = match chunk_to_swap {
        0 => 500,
        _ => 200,
    };
    assert_eq!(response.canister_response.status(), expected_status);
    rt.block_on(async {
        let body_result = response.canister_response.into_body().collect().await;
        if chunk_to_swap == 0 {
            // If the first chunk is swapped (i.e. instead of getting an
            // initial portion of the asset we got a different one,
            // the status indicates the failure and the full body contains
            // the error message.  In this case the verification fails,
            // as we're getting a chunk for which the certification includes
            // "Range"-header, while the original request did not include
            // that header (because it requested the entire asset).
            assert_matches!(body_result,
                Ok(body) if format!("{:?}", body).contains("Response verification failed")
            );
        } else {
            // If the first chunk is ok, but some other chunk is swapped, the response has 200-status,
            // but fetching the full body fails with an error for the corrupted chunk.
            assert_matches!(body_result,
                Err(e) if e.to_string().contains(&format!(
                    "chunk out-of-order: range_begin={}",
                    ASSET_CHUNK_SIZE*(chunk_to_swap+1)))
            );
        }
    });
}

#[rstest]
#[case(TWO_CHUNKS_ASSET_NAME, 0)]
#[case(TWO_CHUNKS_ASSET_NAME, 1)]
#[case(SIX_CHUNKS_ASSET_NAME, 3)]
#[case(SIX_CHUNKS_ASSET_NAME, 5)]
fn test_corrupted_chunk_certificate_for_long_asset_request_fails(
    #[case] asset_name: &str,
    #[case] corrupted_chunk_index: usize,
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let wasm_bytes = rt.block_on(async { utils::load_custom_assets_wasm().await });

    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_application_subnet()
        .build();

    let canister_id = pic.create_canister();
    pic.add_cycles(canister_id, 2_000_000_000_000_000);
    pic.install_canister(canister_id, wasm_bytes, vec![], None);

    let url = pic.auto_progress();

    let agent = Agent::builder().with_url(url).build().unwrap();
    rt.block_on(async {
        agent.fetch_root_key().await.unwrap();
    });

    let http_gateway = HttpGatewayClient::builder()
        .with_agent(agent)
        .build()
        .unwrap();

    let response = rt.block_on(async {
        http_gateway
            .request(HttpGatewayRequestArgs {
                canister_id,
                canister_request: Request::builder()
                    .header(
                        "Test-CorruptCertificateAtIndex",
                        corrupted_chunk_index.to_string(),
                    )
                    .uri(format!("/{asset_name}"))
                    .body(Bytes::new())
                    .unwrap(),
            })
            .send()
            .await
    });
    let expected_status = match corrupted_chunk_index {
        0 => 500,
        _ => 200,
    };
    assert_eq!(response.canister_response.status(), expected_status);
    rt.block_on(async {
        let body_result = response.canister_response.into_body().collect().await;
        if corrupted_chunk_index == 0 {
            // If the first chunk is corrupted, the status indicates the failure
            // and the full body contains the error message.
            let body = body_result.expect("failed getting full body").to_bytes();
            assert_matches!(String::from_utf8_lossy(&body), s if s.contains("Response verification failed"));
        } else {
            // If the first chunk is ok, but some other chunk is corrupted, the response has 200-status,
            // but fetching the full body fails with an error for the corrupted chunk.
            assert_matches!(body_result,
                Err(e) if e.to_string().contains(&format!(
                    "CertificateVerificationFailed for a chunk starting at {}",
                    ASSET_CHUNK_SIZE*corrupted_chunk_index))
            );
        }
    });
}

// The canister claims via Content-Range that a chunk starts at the beginning of the asset,
// while the body contains only the chunk. Verification is skipped (as for raw domains),
// so the Content-Range header is the only information about the chunk's position.
#[rstest]
#[case(SIX_CHUNKS_ASSET_NAME, 1)]
#[case(SIX_CHUNKS_ASSET_NAME, 2)]
#[case(SIX_CHUNKS_ASSET_NAME, 5)]
fn test_long_asset_with_content_range_not_matching_body_fails(
    #[case] asset_name: &str,
    #[case] chunk_to_rewind: usize,
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let wasm_bytes = rt.block_on(async { utils::load_custom_assets_wasm().await });

    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_application_subnet()
        .build();

    let canister_id = pic.create_canister();
    pic.add_cycles(canister_id, 2_000_000_000_000_000);
    pic.install_canister(canister_id, wasm_bytes, vec![], None);

    let url = pic.auto_progress();

    let agent = Agent::builder().with_url(url).build().unwrap();
    rt.block_on(async {
        agent.fetch_root_key().await.unwrap();
    });

    let http_gateway = HttpGatewayClient::builder()
        .with_agent(agent)
        .build()
        .unwrap();

    let response = rt.block_on(async {
        let mut request = http_gateway.request(HttpGatewayRequestArgs {
            canister_id,
            canister_request: Request::builder()
                .header(
                    "Test-RewindContentRangeAtIndex",
                    chunk_to_rewind.to_string(),
                )
                .uri(format!("/{asset_name}"))
                .body(Bytes::new())
                .unwrap(),
        });
        request.unsafe_set_skip_verification(true);
        request.send().await
    });
    assert_eq!(response.canister_response.status(), 200);
    rt.block_on(async {
        let body_result = response.canister_response.into_body().collect().await;
        assert_matches!(body_result,
            Err(e) if e.to_string().contains(&format!(
                "Content-Range header bytes 0-{}/{} does not match body length",
                min(ASSET_CHUNK_SIZE * (chunk_to_rewind + 1), SIX_CHUNKS_ASSET_LEN) - 1,
                SIX_CHUNKS_ASSET_LEN))
        );
    });
}

#[rstest]
#[case(TWO_CHUNKS_ASSET_NAME)]
#[case(SIX_CHUNKS_ASSET_NAME)]
fn test_range_request_yields_range_response(#[case] asset_name: &str) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let wasm_bytes = rt.block_on(async { utils::load_custom_assets_wasm().await });

    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_application_subnet()
        .build();

    let canister_id = pic.create_canister();
    pic.add_cycles(canister_id, 2_000_000_000_000_000);
    pic.install_canister(canister_id, wasm_bytes, vec![], None);

    let url = pic.auto_progress();

    let agent = Agent::builder().with_url(url).build().unwrap();
    rt.block_on(async {
        agent.fetch_root_key().await.unwrap();
    });

    let http_gateway = HttpGatewayClient::builder()
        .with_agent(agent)
        .build()
        .unwrap();

    let response = rt.block_on(async {
        http_gateway
            .request(HttpGatewayRequestArgs {
                canister_id,
                canister_request: Request::builder()
                    .uri(format!("/{asset_name}"))
                    .header("Range", format!("bytes={}-", ASSET_CHUNK_SIZE))
                    .body(Bytes::new())
                    .unwrap(),
            })
            .send()
            .await
    });

    let expected_full_body = long_asset_body(asset_name);
    let expected_response_body =
        &expected_full_body[ASSET_CHUNK_SIZE..min(expected_full_body.len(), 2 * ASSET_CHUNK_SIZE)];
    let response_headers = response
        .canister_response
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
        .collect::<Vec<(&str, &str)>>();

    assert_eq!(response.canister_response.status(), 206);

    // check that the response contains the certificate headers
    assert!(
        contains_header("ic-certificate", response_headers.clone()),
        "response does not contain 'ic-certificate' header"
    );

    assert!(
        contains_header("ic-certificateexpression", response_headers.clone()),
        "response does not contain 'ic-certificateexpression' header"
    );

    let (expected_tree, expected_expr_path) = match asset_name {
        TWO_CHUNKS_ASSET_NAME => (
            "2dn3gwJJaHR0cF9leHBygwGCBFggSWTdPRFfFWgEKQZ+BiFZzAve7DKXnj01bQyTUXTk382DAYIEWCAKuglkxc0SjQBwDsuVb8pIGeVvpPjND9D8XiszPwHlE4MCVWxvbmdfYXNzZXRfdHdvX2NodW5rc4MCQzwkPoMBgwJYIBW6q0uAQ9Nk6Yz3g0GFio3+Dpdp+JJBoFicYCF6c3PMgwJYILO2oX66BdE18jRA1RsVXQX+ZrKlZw/yN1HKGx1BTidrgwJYIJ00HiZ+lGXL+N1vhJKq9Uum0jdi11nuHs8wHrV4GMJuggNAggRYIOBaMemWvoN9j9HzRbCnwx8cc8fHfDMkULjthLiYoiAG",
            "2dn3g2lodHRwX2V4cHJ1bG9uZ19hc3NldF90d29fY2h1bmtzYzwkPg==",
        ),
        SIX_CHUNKS_ASSET_NAME => (
            "2dn3gwJJaHR0cF9leHBygwGDAYIEWCB/EfnAfNGcfmwc3qpa87QAev5Hprf43RtI+uiCg8hro4MBggRYIENaPKkyU+Hxw4uhrGEI7APF3RCOG9nc8b0rOZhYNar6gwJVbG9uZ19hc3NldF9zaXhfY2h1bmtzgwJDPCQ+gwGDAlggFbqrS4BD02TpjPeDQYWKjf4Ol2n4kkGgWJxgIXpzc8yDAYIEWCBP0mGGE5av3XwpV7rypMEVdUZyIrW/OYDNXbD2oLuFooMBgwJYILO2oX66BdE18jRA1RsVXQX+ZrKlZw/yN1HKGx1BTidrgwJYIFLtT/+nW07IzVdaWsCeL70AmohY3deIr3ldj1BzhdlzggNAggRYIKFI1DZwmnmzAI/7BDRO0gfGlgk9BKdVgc/vWjq/BGUPggRYIH++JMclc4T1bc/7ULK/yhUl3Z7g9pvpBhc1cZ6I7Fv9ggRYIFjid/d7a5YQoAt1gfqSSOVrM3XGSUOLfEmPpCAHNB+j",
            "2dn3g2lodHRwX2V4cHJ1bG9uZ19hc3NldF9zaXhfY2h1bmtzYzwkPg==",
        ),
        _ => panic!("no expected certification headers for {asset_name}"),
    };
    utils::assert_certification_headers(
        &response_headers,
        r#"default_certification(ValidationArgs{certification:Certification{request_certification:RequestCertification{certified_request_headers:["range"],certified_query_parameters:[]},response_certification:ResponseCertification{response_header_exclusions:ResponseHeaderList{headers:[]}}}})"#,
        expected_tree,
        expected_expr_path,
    );

    // remove certificate headers before checking the certified headers
    let certified_headers: Vec<(&str, &str)> = response_headers
        .iter()
        .filter(|(key, _)| *key != "ic-certificate" && *key != "ic-certificateexpression")
        .cloned() // To convert from iterator of references to an iterator of owned values
        .collect();

    assert_eq!(
        certified_headers,
        vec![
            ("content-length", expected_response_body.len().to_string().as_str()),
            ("strict-transport-security", "max-age=31536000; includeSubDomains"),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "default-src 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests; block-all-mixed-content"),
            ("referrer-policy", "no-referrer"),
            ("permissions-policy", "accelerometer=(),ambient-light-sensor=(),autoplay=(),battery=(),camera=(),display-capture=(),document-domain=(),encrypted-media=(),fullscreen=(),gamepad=(),geolocation=(),gyroscope=(),layout-animations=(self),legacy-image-formats=(self),magnetometer=(),microphone=(),midi=(),oversized-images=(self),payment=(),picture-in-picture=(),publickey-credentials-get=(),speaker-selection=(),sync-xhr=(self),unoptimized-images=(self),unsized-media=(self),usb=(),screen-wake-lock=(),web-share=(),xr-spatial-tracking=()"),
            ("cross-origin-embedder-policy", "require-corp"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cache-control", "public, no-cache, no-store"),
            ("content-type", "application/octet-stream"),
            ("content-range", &format!(
                "bytes {}-{}/{}",
                ASSET_CHUNK_SIZE,
                min(expected_full_body.len(), 2*ASSET_CHUNK_SIZE) - 1,
                expected_full_body.len()
            ))
        ]
    );

    rt.block_on(async {
        let body = response
            .canister_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();

        assert_eq!(body, expected_response_body);
    });

    assert_response_metadata(
        response.metadata,
        HttpGatewayResponseMetadata {
            upgraded_to_update_call: false,
            response_verification_version: Some(2),
            streamed_with_unverified_callbacks: false,
            streaming_callbacks: Default::default(),
            internal_error: None,
        },
    );
}

fn assert_response_metadata(
    response_metadata: HttpGatewayResponseMetadata,
    expected_response_metadata: HttpGatewayResponseMetadata,
) {
    assert_eq!(
        response_metadata.upgraded_to_update_call,
        expected_response_metadata.upgraded_to_update_call
    );
    assert_eq!(
        response_metadata.response_verification_version,
        expected_response_metadata.response_verification_version
    );
    assert_eq!(
        response_metadata.streamed_with_unverified_callbacks,
        expected_response_metadata.streamed_with_unverified_callbacks
    );
    assert_eq!(
        response_metadata.streaming_callbacks.get(),
        expected_response_metadata.streaming_callbacks.get()
    );
}

fn contains_header(header_name: &str, headers: Vec<(&str, &str)>) -> bool {
    headers.iter().any(|(key, _)| *key == header_name)
}
