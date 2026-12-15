use std::time::{Duration, SystemTime};

use aws_sigv4::http_request::{
    SignableBody, SignableRequest, SignatureLocation, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use secrecy::{ExposeSecret, SecretString};
use time::OffsetDateTime;
use time::macros::format_description;
use tracing::subscriber::NoSubscriber;

use crate::auth::Scope;
use crate::policy::Reason;
use crate::resign::{AwsCredentials, ResignError};
use crate::rule::{AwsRule, ScopeRefusal};

pub const TOKEN_PREFIX: &str = "k8s-aws-v1.";
pub const K8S_AWS_ID: &str = "x-k8s-aws-id";
pub const SERVICE: &str = "sts";
pub const OPERATION: &str = "GetCallerIdentity";
pub const URL_EXPIRES: Duration = Duration::from_secs(60);
pub const TOKEN_LIFETIME: Duration = Duration::from_secs(14 * 60);
const MAX_CLUSTER_NAME: usize = 100;
const MAX_REGION: usize = 32;
const SIGNATURE: &str = "X-Amz-Signature";
const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub fn is_cluster_name(name: &str) -> bool {
    (1..=MAX_CLUSTER_NAME).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn is_region(region: &str) -> bool {
    (1..=MAX_REGION).contains(&region.len())
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ApiVersion {
    V1,
    #[default]
    V1Beta1,
    V1Alpha1,
}

impl ApiVersion {
    pub const ALL: [ApiVersion; 3] = [ApiVersion::V1, ApiVersion::V1Beta1, ApiVersion::V1Alpha1];

    pub fn as_str(self) -> &'static str {
        match self {
            ApiVersion::V1 => "client.authentication.k8s.io/v1",
            ApiVersion::V1Beta1 => "client.authentication.k8s.io/v1beta1",
            ApiVersion::V1Alpha1 => "client.authentication.k8s.io/v1alpha1",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|version| version.as_str() == value)
    }
}

pub fn check(rule: &AwsRule, cluster: &str, region: &str) -> Result<(), Reason> {
    if !rule.issues_eks_token(cluster) {
        return Err(Reason::EksClusterNotAllowed);
    }
    let scope = Scope {
        date: String::new(),
        region: region.to_string(),
        service: SERVICE.to_string(),
    };
    match rule.refuses(&scope) {
        Some(ScopeRefusal::Service) => return Err(Reason::ServiceNotAllowed),
        Some(ScopeRefusal::Region) => return Err(Reason::RegionNotAllowed),
        None => {}
    }
    if rule.refuses_operation(SERVICE, &[OPERATION.to_string()]) {
        return Err(Reason::OperationNotAllowed);
    }
    Ok(())
}

pub fn sts_host(region: &str) -> String {
    let domain = if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    };
    format!("{SERVICE}.{region}.{domain}")
}

pub fn token(
    credentials: &AwsCredentials,
    cluster: &str,
    region: &str,
    time: SystemTime,
) -> Result<SecretString, ResignError> {
    let base = format!(
        "https://{}/?Action={OPERATION}&Version=2011-06-15",
        sts_host(region)
    );
    let request = SignableRequest::new(
        "GET",
        base.as_str(),
        [(K8S_AWS_ID, cluster)].into_iter(),
        SignableBody::Bytes(&[]),
    )
    .map_err(|_| ResignError::Signing)?;
    let mut settings = SigningSettings::default();
    settings.signature_location = SignatureLocation::QueryParams;
    settings.expires_in = Some(URL_EXPIRES);
    let identity = credentials.signing().into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(SERVICE)
        .time(time)
        .settings(settings)
        .build()
        .map_err(|_| ResignError::Signing)?
        .into();
    let signed =
        tracing::subscriber::with_default(NoSubscriber::default(), || sign(request, &params));
    let (instructions, _) = signed.map_err(|_| ResignError::Signing)?.into_parts();
    let (_, query) = instructions.into_parts();
    let (signature, rest): (Vec<_>, Vec<_>) =
        query.into_iter().partition(|(name, _)| *name == SIGNATURE);
    let mut url = base;
    for (name, value) in rest.iter().chain(&signature) {
        url.push('&');
        url.push_str(name);
        url.push('=');
        url.extend(utf8_percent_encode(value, QUERY_VALUE));
    }
    let url = SecretString::from(url);
    Ok(SecretString::from(format!(
        "{TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(url.expose_secret())
    )))
}

pub fn expiration(issued: SystemTime, credentials_expire: Option<SystemTime>) -> String {
    let expires = credentials_expire.map_or(issued + TOKEN_LIFETIME, |until| {
        until.min(issued + TOKEN_LIFETIME)
    });
    utc_timestamp(expires)
}

pub(crate) fn utc_timestamp(at: SystemTime) -> String {
    OffsetDateTime::from(at)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
        ))
        .unwrap_or_default()
}

pub fn exec_credential(
    token: &SecretString,
    api_version: ApiVersion,
    issued: SystemTime,
    credentials_expire: Option<SystemTime>,
) -> Bytes {
    let credential = serde_json::json!({
        "kind": "ExecCredential",
        "apiVersion": api_version.as_str(),
        "spec": {},
        "status": {
            "expirationTimestamp": expiration(issued, credentials_expire),
            "token": token.expose_secret(),
        },
    });
    Bytes::from(format!("{credential}\n"))
}
