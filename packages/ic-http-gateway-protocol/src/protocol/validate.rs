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
use ic_utils::interfaces::http_request::HeaderField;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CERT_TIME_OFFSET_NS: u128 = 300_000_000_000;

/// The canister metadata that lists the response verification versions the canister supports,
/// as comma-separated decimal numbers.
const SUPPORTED_CERTIFICATE_VERSIONS: &str = "supported_certificate_versions";

/// Verifies the response with a verification version of at least `min_verification_version`.
///
/// Responses are requested with [MAX_VERIFICATION_VERSION], but the version that is used is the
/// one the response claims, so a response verified with a lower version is only accepted if the
/// certified metadata of the canister does not list a higher one. This only protects canisters
/// that list the versions they support in that metadata: its absence proves nothing about the
/// canister, it is only what a canister that predates the metadata looks like.
///
/// The certificate of the metadata only has to be as recent as the agent requires certificates to
/// be, like the certificate of the response. Until the certificates from before a canister starts
/// to support a higher version have expired, a replica can still answer with a response and the
/// metadata from before, as it can with any state that is that recent.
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

/// Fails unless the `IC-CertificateExpression` header that is returned with a response with
/// `headers` is the one that the response is verified with. This header tells a response for
/// which the canister certifiably skips verification, whose status code, headers and body are
/// not certified, from a certified one.
///
/// Verification uses the last such header, so a response with more than one is rejected: whoever
/// reads the first one could take another expression for the one that was verified. So is a
/// response whose `Connection` header nominates the header, which would remove it from the
/// response that is returned.
pub(crate) fn check_certificate_expression_header(
    headers: &[HeaderField],
) -> Result<(), AgentError> {
    let is_certificate_expression = |name: &str| {
        name.trim()
            .eq_ignore_ascii_case(CERTIFICATE_EXPRESSION_HEADER_NAME)
    };
    let certificate_expressions = headers
        .iter()
        .filter(|HeaderField(name, _)| is_certificate_expression(name))
        .count();
    if certificate_expressions > 1 {
        return Err(AgentError::InvalidHttpResponse(format!(
            "multiple {CERTIFICATE_EXPRESSION_HEADER_NAME} headers in response"
        )));
    }
    let is_nominated = headers
        .iter()
        .filter(|HeaderField(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|HeaderField(_, value)| value.split(','))
        .any(is_certificate_expression);
    if is_nominated {
        return Err(AgentError::InvalidHttpResponse(format!(
            "{CERTIFICATE_EXPRESSION_HEADER_NAME} header nominated by the Connection header of \
            the response"
        )));
    }
    Ok(())
}

/// Fails if the certified `supported_certificate_versions` metadata of the canister lists a
/// version above `version` that could have been used instead.
/// A certified absence of the metadata is taken for a canister that lists no version, and is
/// accepted with version 1. A lookup that fails for any other reason fails the verification.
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
