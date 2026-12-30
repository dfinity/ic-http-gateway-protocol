use crate::HttpGatewayResult;
use candid::Principal;
use ic_agent::{
    hash_tree::{Label, LookupResult},
    Agent, AgentError,
};
use ic_http_certification::{HttpRequest, HttpResponse, CERTIFICATE_EXPRESSION_HEADER_NAME};
use ic_response_verification::{
    types::VerificationInfo, verify_request_response_pair, ResponseVerificationError,
    MAX_VERIFICATION_VERSION,
};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CERT_TIME_OFFSET_NS: u128 = 300_000_000_000;

/// The canister metadata that lists the response verification versions the canister supports,
/// as comma-separated decimal numbers.
const SUPPORTED_CERTIFICATE_VERSIONS: &str = "supported_certificate_versions";

/// Verifies the response with a verification version of at least `min_verification_version`.
///
/// Responses are requested with [MAX_VERIFICATION_VERSION], but the version that is used is the
/// one the response claims, so a response verified with a lower version is only accepted if the
/// certified metadata of the canister shows that it does not support a higher one.
///
/// The certificate of the metadata only has to be as recent as the agent requires certificates to
/// be, like the certificate of the response. Until the certificates from before a canister starts
/// to support a higher version have expired, a replica can still answer with a response and the
/// metadata from before, as it can with any state that is that recent.
///
/// A response with more than one `IC-CertificateExpression` header is rejected: verification
/// uses the last one, so a header in front of it could pass off a response for which the canister
/// certifiably skips verification as a certified one to whoever reads the first one.
pub async fn validate(
    agent: &Agent,
    canister_id: &Principal,
    request: HttpRequest<'_>,
    response: HttpResponse<'_>,
    skip_verification: bool,
    min_verification_version: u8,
) -> HttpGatewayResult<Option<VerificationInfo>> {
    if skip_verification {
        // TODO: Remove this (FOLLOW-483)
        // Canisters don't have to provide certified variables
        // This should change in the future, grandfathering in current implementations
        return Ok(None);
    }

    let certificate_expressions = response
        .headers()
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(CERTIFICATE_EXPRESSION_HEADER_NAME))
        .count();
    if certificate_expressions > 1 {
        return Err(AgentError::InvalidHttpResponse(format!(
            "multiple {CERTIFICATE_EXPRESSION_HEADER_NAME} headers in response"
        ))
        .into());
    }

    let ic_public_key = agent.read_root_key();
    let verification_info = verify_request_response_pair(
        request,
        response,
        canister_id.as_slice(),
        get_current_time_in_ns(),
        MAX_CERT_TIME_OFFSET_NS,
        ic_public_key.as_slice(),
        min_verification_version,
    )?;
    if verification_info.verification_version < u16::from(MAX_VERIFICATION_VERSION) {
        check_no_higher_version_supported(
            agent,
            canister_id,
            verification_info.verification_version,
        )
        .await?;
    }
    Ok(Some(verification_info))
}

/// Fails unless the certified `supported_certificate_versions` metadata of the canister shows
/// that it supports no version above `version` that could have been used instead.
/// Only a certified absence of the metadata means that the canister supports version 1 only:
/// a lookup that fails for any other reason fails the verification.
async fn check_no_higher_version_supported(
    agent: &Agent,
    canister_id: &Principal,
    version: u16,
) -> HttpGatewayResult<()> {
    let path = [
        "canister".as_bytes(),
        canister_id.as_slice(),
        "metadata".as_bytes(),
        SUPPORTED_CERTIFICATE_VERSIONS.as_bytes(),
    ];
    let labels = || path.map(Label::from_bytes).to_vec();
    // The certificate is returned once it is verified, and the metadata is only looked up in it
    // then. A failure to verify it is never taken for an absence of the metadata: checking its
    // delegation, which the replica chooses, looks up paths that may be absent as well, before
    // the certificate is authenticated.
    let certificate = agent.read_state_raw(vec![labels()], *canister_id).await?;
    let supported_versions = match certificate.tree.lookup_path(path) {
        LookupResult::Found(supported_versions) => supported_versions,
        LookupResult::Absent => return Ok(()),
        LookupResult::Unknown => return Err(AgentError::LookupPathUnknown(labels()).into()),
        LookupResult::Error => return Err(AgentError::LookupPathError(labels()).into()),
    };

    let downgrade_error =
        |supported_version: u8| ResponseVerificationError::RequestedVerificationVersionMismatch {
            min_requested_verification_version: supported_version,
            requested_version: u8::try_from(version).unwrap_or(u8::MAX),
        };
    // Metadata that cannot be parsed is taken to list a higher version.
    let supported_versions = std::str::from_utf8(supported_versions)
        .map_err(|_| downgrade_error(MAX_VERIFICATION_VERSION))?;
    for supported_version in supported_versions
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let supported_version = supported_version
            .parse::<u16>()
            .map_err(|_| downgrade_error(MAX_VERIFICATION_VERSION))?;
        if supported_version > version && supported_version <= u16::from(MAX_VERIFICATION_VERSION) {
            return Err(downgrade_error(supported_version as u8).into());
        }
    }
    Ok(())
}

fn get_current_time_in_ns() -> u128 {
    let start = SystemTime::now();

    start
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_nanos()
}
