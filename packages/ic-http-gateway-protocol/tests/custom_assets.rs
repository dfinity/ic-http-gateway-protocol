use bytes::Bytes;
use http::Request;
use http_body_util::BodyExt;
use ic_agent::Agent;
use ic_http_gateway_protocol::{
    HttpGatewayClient, HttpGatewayRequestArgs, HttpGatewayResponseMetadata,
};
use pocket_ic::PocketIcBuilder;

mod utils;

#[test]
fn test_custom_assets_index_html() {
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
                canister_request: Request::builder().uri("/").body(Bytes::new()).unwrap(),
            })
            .send()
            .await
    });

    let index_html = b"<html><body>Hello, world!</body></html>";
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

    utils::assert_certification_headers(
        &response_headers,
        "default_certification(ValidationArgs{certification:Certification{request_certification:RequestCertification{certified_request_headers:[],certified_query_parameters:[]},response_certification:ResponseCertification{response_header_exclusions:ResponseHeaderList{headers:[]}}}})",
        "2dn3gwJJaHR0cF9leHBygwGDAYMBgwJAgwGDAkM8JD6DAlggZJ9uewyHp3ARNF6TYCkFV9lVfAPN4djMz0z02RPSrzeDAlgga8dO2hVesZdvhoPUG8f45bbp3QK0tR0Djcs/7jY3rGmDAlgghl1JussNBsC9Wrp75+HpN4sxuqhlZCjZjLQS9QLP7UWCA0CCBFggvTOmmMoM66Nb2JV/L/z17Brwig3re9v+ijA2cxVpoByCBFggCLaVUTMjhgNs5HbLBVCHd3ggh3yhf9w0bDEqrCae6MWCBFggU53hNiatiIA754PoKEC0d0l/NttgMRdtJpONJDpPPfKCBFggWOJ393trlhCgC3WB+pJI5WszdcZJQ4t8SY+kIAc0H6M=",
        "2dn3g2lodHRwX2V4cHJgYzwkPg==",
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
            ("content-length", index_html.len().to_string().as_str()),
            ("strict-transport-security", "max-age=31536000; includeSubDomains"),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "default-src 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests; block-all-mixed-content"),
            ("referrer-policy", "no-referrer"),
            ("permissions-policy", "accelerometer=(),ambient-light-sensor=(),autoplay=(),battery=(),camera=(),display-capture=(),document-domain=(),encrypted-media=(),fullscreen=(),gamepad=(),geolocation=(),gyroscope=(),layout-animations=(self),legacy-image-formats=(self),magnetometer=(),microphone=(),midi=(),oversized-images=(self),payment=(),picture-in-picture=(),publickey-credentials-get=(),speaker-selection=(),sync-xhr=(self),unoptimized-images=(self),unsized-media=(self),usb=(),screen-wake-lock=(),web-share=(),xr-spatial-tracking=()"),
            ("cross-origin-embedder-policy", "require-corp"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cache-control", "public, no-cache, no-store"),
            ("content-type", "text/html"),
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

        assert_eq!(body, index_html);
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
