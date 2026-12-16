use http::HeaderName;
use http::request::Parts;

use crate::assume;
use crate::auth::{AuthError, Scope, SigV4Auth};
use crate::hosts::{self, BlockedHost};
use crate::operation::{self, CredentialOperation};
use crate::rule::{self, AwsRule, ScopeRefusal};

pub const X_AMZ_CONTENT_SHA256: HeaderName = HeaderName::from_static("x-amz-content-sha256");
pub const S3: &str = "s3";
const STS: &str = "sts";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const STREAMING_UNSIGNED_PAYLOAD_TRAILER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Buffered,
    Precomputed(String),
    Unsigned,
    StreamingUnsignedTrailer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    BlockedHost(BlockedHost),
    NotBound,
    UnsupportedLocation,
    BadAuthorization,
    ServiceNotAllowed,
    RegionNotAllowed,
    OperationNotAllowed,
    Limited,
    CredentialOperation,
    UnsignedCredentialOperation,
    SignedChunks,
    BadPayloadHash,
    BodyTooLarge,
    EncodedBody,
    EndpointMismatch,
    BufferBusy,
    SsoLoginRequired,
    SsoRefused,
    SsoUnavailable,
    UnknownDummy,
    EksClusterNotAllowed,
    AssumeRoleParameters,
    RoleNotAssumable,
    AssumeRoleRefused,
    AssumeRoleUnavailable,
    SwitchedOff,
}

impl Reason {
    pub fn name(self) -> &'static str {
        match self {
            Reason::BlockedHost(host) => host.name(),
            Reason::NotBound => "not_bound",
            Reason::UnsupportedLocation => "unsupported_location",
            Reason::BadAuthorization => "bad_authorization",
            Reason::ServiceNotAllowed => "service_not_allowed",
            Reason::RegionNotAllowed => "region_not_allowed",
            Reason::OperationNotAllowed => "operation_not_allowed",
            Reason::Limited => "limited",
            Reason::CredentialOperation => "credential_operation",
            Reason::UnsignedCredentialOperation => "unsigned_credential_operation",
            Reason::SignedChunks => "signed_chunks",
            Reason::BadPayloadHash => "bad_payload_hash",
            Reason::BodyTooLarge => "body_too_large",
            Reason::EncodedBody => "encoded_body",
            Reason::EndpointMismatch => "endpoint_mismatch",
            Reason::BufferBusy => "buffer_busy",
            Reason::SsoLoginRequired => "sso_login_required",
            Reason::SsoRefused => "sso_refused",
            Reason::SsoUnavailable => "sso_unavailable",
            Reason::UnknownDummy => "unknown_dummy",
            Reason::EksClusterNotAllowed => "eks_cluster_not_allowed",
            Reason::AssumeRoleParameters => "assume_role_parameters",
            Reason::RoleNotAssumable => "role_not_assumable",
            Reason::AssumeRoleRefused => "assume_role_refused",
            Reason::AssumeRoleUnavailable => "assume_role_unavailable",
            Reason::SwitchedOff => "off",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Reason::BlockedHost(_) => "requests to AWS sign-in and SSO endpoints are refused",
            Reason::NotBound => "the AWS dummy key was sent to a host outside amazonaws.com",
            Reason::UnsupportedLocation => {
                "the dummy key is not the access key of a SigV4 Authorization header (presigned URLs are not supported)"
            }
            Reason::BadAuthorization => "the SigV4 Authorization header could not be parsed",
            Reason::ServiceNotAllowed => "the service is not in the rule's services",
            Reason::RegionNotAllowed => "the region is not in the rule's regions",
            Reason::OperationNotAllowed => "the operation is not in the rule's operations",
            Reason::Limited => "the rule is over its limits",
            Reason::CredentialOperation => "operations that issue AWS credentials are refused",
            Reason::UnsignedCredentialOperation => {
                "unsigned operations that issue AWS credentials are refused"
            }
            Reason::SignedChunks => "chunk-signed (streaming) uploads are not supported",
            Reason::BadPayloadHash => "x-amz-content-sha256 is missing or not a SHA-256 hex digest",
            Reason::BodyTooLarge => "the request body is over the size limit for re-signing",
            Reason::EncodedBody => "the request body is compressed, so it cannot be checked",
            Reason::EndpointMismatch => {
                "the host is not the endpoint of the signed service and region"
            }
            Reason::BufferBusy => "too many AWS request bodies are being buffered; retry shortly",
            Reason::SsoLoginRequired => "the SSO session needs `credshim aws sso login`",
            Reason::SsoRefused => "AWS refused the SSO role credentials",
            Reason::SsoUnavailable => "the SSO role credentials could not be obtained",
            Reason::UnknownDummy => "the access key ID is not the dummy of any AWS rule",
            Reason::EksClusterNotAllowed => {
                "the cluster is not in the rule's eks_clusters (a rule without eks_clusters issues no EKS tokens)"
            }
            Reason::AssumeRoleParameters => {
                "AssumeRole through credshim takes only RoleArn, RoleSessionName and DurationSeconds; parameters that change the session (Policy, PolicyArns, Tags, ExternalId, SerialNumber, SourceIdentity and others) are refused"
            }
            Reason::RoleNotAssumable => {
                "the role ARN is not the role_arn of an aws_assume_role whose source is this rule"
            }
            Reason::AssumeRoleRefused => "STS refused to assume the role of the aws_assume_role",
            Reason::AssumeRoleUnavailable => {
                "the credentials of the aws_assume_role could not be obtained from STS"
            }
            Reason::SwitchedOff => "the rule is switched off",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Labels {
    pub scope: Option<Scope>,
    pub operation: Option<String>,
}

#[derive(Debug)]
pub enum Decision<'r> {
    Pass(Labels),
    Resign(Resign<'r>),
    Assume(AssumeAnswer<'r>),
    Deny(Denial<'r>),
}

#[derive(Debug)]
pub struct AssumeAnswer<'r> {
    pub source: &'r AwsRule,
    pub rule: &'r AwsRule,
    pub labels: Labels,
}

#[derive(Debug)]
pub struct Resign<'r> {
    pub rule: &'r AwsRule,
    pub auth: SigV4Auth,
    pub payload: Payload,
    pub labels: Labels,
}

#[derive(Debug)]
pub struct Denial<'r> {
    pub rule: Option<&'r AwsRule>,
    pub reason: Reason,
    pub labels: Labels,
}

pub fn needs_body(rules: &[AwsRule], host: &str, parts: &Parts) -> bool {
    if !hosts::is_aws_host(host) {
        return false;
    }
    if operation::unsigned_operation_hosts().any(|prefix| hosts::has_prefix(host, prefix)) {
        return true;
    }
    base_in(rules, parts).is_some()
        && !matches!(
            SigV4Auth::from_headers(&parts.headers),
            Ok(Some(auth)) if auth.scope.service == S3
        )
}

pub fn decide<'r>(
    rules: &'r [AwsRule],
    host: &str,
    parts: &Parts,
    body: Option<&[u8]>,
) -> Decision<'r> {
    decide_switched(rules, host, parts, body, |_| true)
}

pub fn decide_switched<'r>(
    rules: &'r [AwsRule],
    host: &str,
    parts: &Parts,
    body: Option<&[u8]>,
    is_on: impl Fn(&AwsRule) -> bool,
) -> Decision<'r> {
    let deny = |rule, reason, labels| {
        Decision::Deny(Denial {
            rule,
            reason,
            labels,
        })
    };
    if let Some(blocked) = hosts::blocked(host) {
        return deny(None, Reason::BlockedHost(blocked), Labels::default());
    }
    let base = base_in(rules, parts);
    if !hosts::is_aws_host(host) {
        return match base {
            Some(rule) => deny(Some(rule), Reason::NotBound, Labels::default()),
            None => Decision::Pass(Labels::default()),
        };
    }
    let rule = match base {
        Some(base) if !is_on(base) => {
            return deny(Some(base), Reason::SwitchedOff, Labels::default());
        }
        Some(base) => Some(
            rules
                .iter()
                .find(|rule| rule.takes_over() == Some(base.name()) && is_on(rule))
                .unwrap_or(base),
        ),
        None => None,
    };
    let auth = SigV4Auth::from_headers(&parts.headers);
    let encoded = parts
        .headers
        .get_all(http::header::CONTENT_ENCODING)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
    if body.is_some() && encoded {
        return deny(rule, Reason::EncodedBody, Labels::default());
    }
    let names = operation::names(parts, body);
    let labels = Labels {
        scope: auth
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map(|auth| auth.scope.clone()),
        operation: operation::label(&names).map(str::to_string),
    };
    let scope_service = labels.scope.as_ref().map(|scope| scope.service.as_str());
    if let Some(op) = operation::credential_operation(scope_service, host, parts, &names) {
        let labels = Labels {
            operation: Some(op.name.to_string()),
            ..labels.clone()
        };
        if op.auth == operation::Auth::None {
            return deny(rule, Reason::UnsignedCredentialOperation, labels);
        }
        if let Some(base) = base {
            return assume_role(rules, base, op, host, parts, body, auth, labels);
        }
    }
    let Some(rule) = rule else {
        return Decision::Pass(labels);
    };
    let auth = match auth {
        Ok(Some(auth)) if auth.access_key_id == rule.dummy() => auth,
        Ok(_) => return deny(Some(rule), Reason::UnsupportedLocation, labels),
        Err(_) => return deny(Some(rule), Reason::BadAuthorization, labels),
    };
    match rule.refuses(&auth.scope) {
        Some(ScopeRefusal::Service) => return deny(Some(rule), Reason::ServiceNotAllowed, labels),
        Some(ScopeRefusal::Region) => return deny(Some(rule), Reason::RegionNotAllowed, labels),
        None => {}
    }
    if !hosts::is_endpoint_of(host, &auth.scope.service, &auth.scope.region) {
        return deny(Some(rule), Reason::EndpointMismatch, labels);
    }
    let candidates = operation::identify(&auth.scope, host, parts, &names);
    let service = operation::signing_name(&auth.scope.service);
    let refused = rule.refuses_operation(service, &candidates);
    let shown = if refused {
        candidates
            .iter()
            .find(|candidate| rule.refuses_operation(service, std::slice::from_ref(candidate)))
    } else {
        candidates.first()
    };
    let labels = Labels {
        operation: shown
            .and_then(|name| operation::label(std::slice::from_ref(name)))
            .map(str::to_string)
            .or(labels.operation),
        ..labels
    };
    if refused {
        return deny(Some(rule), Reason::OperationNotAllowed, labels);
    }
    let payload = if auth.scope.service == S3 {
        match s3_payload(parts) {
            Ok(payload) => payload,
            Err(reason) => return deny(Some(rule), reason, labels),
        }
    } else {
        Payload::Buffered
    };
    Decision::Resign(Resign {
        rule,
        auth,
        payload,
        labels,
    })
}

#[allow(clippy::too_many_arguments)]
fn assume_role<'r>(
    rules: &'r [AwsRule],
    source: &'r AwsRule,
    op: &CredentialOperation,
    host: &str,
    parts: &Parts,
    body: Option<&[u8]>,
    auth: Result<Option<SigV4Auth>, AuthError>,
    labels: Labels,
) -> Decision<'r> {
    let deny = |reason| {
        Decision::Deny(Denial {
            rule: Some(source),
            reason,
            labels: labels.clone(),
        })
    };
    let parameters = sts_parameters(parts, body);
    let mut role_arns = parameters
        .iter()
        .filter(|(key, _)| key == "RoleArn")
        .map(|(_, value)| value.as_str());
    let assumed = match (role_arns.next(), role_arns.next()) {
        (Some(role_arn), None) if op.signing_name == STS && op.name == assume::OPERATION => {
            rule::assumed_from(rules, source.name(), role_arn)
        }
        _ => None,
    };
    let Some(assumed) = assumed else {
        return deny(Reason::CredentialOperation);
    };
    let auth = match auth {
        Ok(Some(auth)) if auth.access_key_id == source.dummy() => auth,
        Ok(_) => return deny(Reason::UnsupportedLocation),
        Err(_) => return deny(Reason::BadAuthorization),
    };
    match source.refuses(&auth.scope) {
        Some(ScopeRefusal::Service) => return deny(Reason::ServiceNotAllowed),
        Some(ScopeRefusal::Region) => return deny(Reason::RegionNotAllowed),
        None => {}
    }
    if !hosts::is_endpoint_of(host, &auth.scope.service, &auth.scope.region) {
        return deny(Reason::EndpointMismatch);
    }
    if source.refuses_operation(STS, &[assume::OPERATION.to_string()]) {
        return deny(Reason::OperationNotAllowed);
    }
    if parameters
        .iter()
        .any(|(key, _)| !assume::PARAMETERS.contains(&key.as_str()))
    {
        return deny(Reason::AssumeRoleParameters);
    }
    Decision::Assume(AssumeAnswer {
        source,
        rule: assumed,
        labels,
    })
}

fn sts_parameters(parts: &Parts, body: Option<&[u8]>) -> Vec<(String, String)> {
    let query = parts.uri.query().unwrap_or_default().as_bytes();
    [Some(query), body]
        .into_iter()
        .flatten()
        .flat_map(form_urlencoded::parse)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

pub fn base_in<'r>(rules: &'r [AwsRule], parts: &Parts) -> Option<&'r AwsRule> {
    rules
        .iter()
        .filter(|rule| rule.takes_over().is_none())
        .find(|rule| credshim_core::appears_in(rule.dummy(), parts))
}

fn s3_payload(parts: &Parts) -> Result<Payload, Reason> {
    let mut values = parts.headers.get_all(X_AMZ_CONTENT_SHA256).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(Reason::BadPayloadHash);
    };
    let value = value.to_str().map_err(|_| Reason::BadPayloadHash)?;
    match value {
        UNSIGNED_PAYLOAD => Ok(Payload::Unsigned),
        STREAMING_UNSIGNED_PAYLOAD_TRAILER => Ok(Payload::StreamingUnsignedTrailer),
        hash if hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Ok(Payload::Precomputed(hash.to_string()))
        }
        other if other.starts_with("STREAMING-") => Err(Reason::SignedChunks),
        _ => Err(Reason::BadPayloadHash),
    }
}
