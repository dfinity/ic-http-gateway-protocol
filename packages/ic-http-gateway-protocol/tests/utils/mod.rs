use std::path::PathBuf;
use tokio::{fs::File, io::AsyncReadExt};

pub async fn load_custom_assets_wasm() -> Vec<u8> {
    load_wasm("http_gateway_canister_custom_assets").await
}

async fn load_wasm(canister: &str) -> Vec<u8> {
    let file_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.dfx/local/canisters")
        .join(canister)
        .join(format!("{}.wasm.gz", canister));

    load_file(file_path).await
}

async fn load_file(file_path: PathBuf) -> Vec<u8> {
    let mut file = File::open(&file_path)
        .await
        .unwrap_or_else(|_| panic!("error opening file {:?}", file_path));

    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer).await.unwrap();

    buffer
}

/// Checks the exact values of the certification headers in a response, except for the
/// `certificate` field of the `IC-Certificate` header, which holds a signature by the subnet and
/// the time of the certificate, so it differs from run to run. The gateway has verified it.
///
/// `expected_tree` and `expected_expr_path` are the base64 encoded CBOR that the canister writes,
/// so this pins the exact bytes of the `tree` and `expr_path` fields.
pub fn assert_certification_headers(
    headers: &[(&str, &str)],
    expected_expression: &str,
    expected_tree: &str,
    expected_expr_path: &str,
) {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| *key == name)
            .unwrap_or_else(|| panic!("response does not contain '{name}' header"))
            .1
    };

    assert_eq!(header("ic-certificateexpression"), expected_expression);

    let ic_certificate = header("ic-certificate");
    let (certificate, other_fields) = ic_certificate
        .strip_prefix("certificate=:")
        .and_then(|value| value.split_once(":, "))
        .unwrap_or_else(|| panic!("unexpected 'ic-certificate' header: {ic_certificate}"));
    assert!(!certificate.is_empty());
    assert_eq!(
        other_fields,
        format!("tree=:{expected_tree}:, expr_path=:{expected_expr_path}:, version=2")
    );
}
