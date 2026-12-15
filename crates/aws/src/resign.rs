use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PercentEncodingMode, SignableBody, SignableRequest, SigningSettings, UriPathNormalizationMode,
    sign,
};
use aws_sigv4::sign::v4;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue};
use http::request::Parts;
use http::{Method, Request};
use secrecy::{ExposeSecret, SecretString};
use tracing::subscriber::NoSubscriber;

use crate::auth::{AuthError, X_AMZ_DATE};
use crate::policy::{Payload, Resign, S3};

pub const X_AMZ_SECURITY_TOKEN: HeaderName = HeaderName::from_static("x-amz-security-token");
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded; charset=utf-8";
pub(crate) const SCRUBBED_SECRET: &str = "credshim-scrubbed-aws-secret-access-key";

pub struct AwsCredentials {
    access_key_id: SecretString,
    secret_access_key: SecretString,
    session_token: Option<SecretString>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CredentialsError {
    #[error("the {0} is empty or contains characters other than visible ASCII")]
    NotVisibleAscii(&'static str),
}

impl AwsCredentials {
    pub fn new(
        access_key_id: SecretString,
        secret_access_key: SecretString,
        session_token: Option<SecretString>,
    ) -> Result<Self, CredentialsError> {
        let fields = [
            ("access key ID", Some(&access_key_id)),
            ("secret access key", Some(&secret_access_key)),
            ("session token", session_token.as_ref()),
        ];
        for (field, value) in fields {
            if let Some(value) = value
                && !is_visible_ascii(value.expose_secret())
            {
                return Err(CredentialsError::NotVisibleAscii(field));
            }
        }
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }

    pub(crate) fn signing(&self) -> Credentials {
        Credentials::new(
            self.access_key_id.expose_secret(),
            self.secret_access_key.expose_secret(),
            self.session_token
                .as_ref()
                .map(|token| token.expose_secret().to_string()),
            None,
            "credshim",
        )
    }
}

fn is_visible_ascii(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Default)]
pub struct Signer {
    keys: HashMap<String, (String, Arc<AwsCredentials>)>,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.keys.keys()).finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ResignError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error("a signed header value is not visible ASCII")]
    HeaderValue,
    #[error("the request could not be re-signed")]
    Signing,
}

impl Signer {
    pub fn insert(&mut self, rule: &str, dummy: &str, credentials: AwsCredentials) {
        self.keys
            .insert(rule.to_string(), (dummy.to_string(), Arc::new(credentials)));
    }

    pub fn credentials(&self, rule: &str) -> Option<Arc<AwsCredentials>> {
        self.keys
            .get(rule)
            .map(|(_, credentials)| credentials.clone())
    }

    pub fn scrub_pairs(&self) -> Vec<(SecretString, String)> {
        let mut pairs = Vec::new();
        for (dummy, credentials) in self.keys.values() {
            pairs.push((credentials.access_key_id.clone(), dummy.clone()));
            pairs.push((
                credentials.secret_access_key.clone(),
                SCRUBBED_SECRET.to_string(),
            ));
            if let Some(token) = &credentials.session_token {
                pairs.push((token.clone(), SCRUBBED_SECRET.to_string()));
            }
        }
        pairs
    }
}

pub fn resign(
    plan: &Resign<'_>,
    credentials: &AwsCredentials,
    parts: &mut Parts,
    authority: &str,
    body: &[u8],
) -> Result<(), ResignError> {
    let time = plan
        .auth
        .signing_time(&parts.headers, std::time::SystemTime::now())?;
    let signed: Vec<(String, String)> = plan
        .auth
        .signed_headers
        .iter()
        .filter(|name| {
            !matches!(
                name.as_str(),
                "host" | X_AMZ_DATE | "authorization" | "x-amz-security-token"
            )
        })
        .flat_map(|name| {
            parts
                .headers
                .get_all(name.as_str())
                .iter()
                .map(move |value| (name, value))
        })
        .map(|(name, value)| {
            value
                .to_str()
                .map(|value| (name.clone(), value.to_string()))
                .map_err(|_| ResignError::HeaderValue)
        })
        .collect::<Result<_, _>>()?;
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |path_and_query| path_and_query.as_str());
    let signable_body = match &plan.payload {
        Payload::Buffered => SignableBody::Bytes(body),
        Payload::Precomputed(hash) => SignableBody::Precomputed(hash.clone()),
        Payload::Unsigned => SignableBody::UnsignedPayload,
        Payload::StreamingUnsignedTrailer => SignableBody::StreamingUnsignedPayloadTrailer,
    };
    let request = SignableRequest::new(
        parts.method.as_str(),
        format!("https://{authority}{path}"),
        signed
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        signable_body,
    )
    .map_err(|_| ResignError::Signing)?;
    let mut settings = SigningSettings::default();
    settings.excluded_headers = None;
    if plan.auth.scope.service == S3 {
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    }
    let identity = credentials.signing().into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(&plan.auth.scope.region)
        .name(&plan.auth.scope.service)
        .time(time)
        .settings(settings)
        .build()
        .map_err(|_| ResignError::Signing)?
        .into();
    let signed =
        tracing::subscriber::with_default(NoSubscriber::default(), || sign(request, &params));
    let (instructions, _) = signed.map_err(|_| ResignError::Signing)?.into_parts();
    parts.headers.remove(AUTHORIZATION);
    parts.headers.remove(X_AMZ_SECURITY_TOKEN);
    let (headers, _) = instructions.into_parts();
    for header in headers {
        let mut value = HeaderValue::from_str(header.value()).map_err(|_| ResignError::Signing)?;
        value.set_sensitive(true);
        parts
            .headers
            .insert(HeaderName::from_static(header.name()), value);
    }
    Ok(())
}

pub(crate) fn signed_sts_request(
    credentials: &AwsCredentials,
    host: &str,
    region: &str,
    body: Bytes,
    time: std::time::SystemTime,
) -> Result<Request<Bytes>, ResignError> {
    let url = format!("https://{host}/");
    let signable = SignableRequest::new(
        "POST",
        url.as_str(),
        [("content-type", FORM_CONTENT_TYPE)].into_iter(),
        SignableBody::Bytes(&body),
    )
    .map_err(|_| ResignError::Signing)?;
    let identity = credentials.signing().into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name("sts")
        .time(time)
        .settings(SigningSettings::default())
        .build()
        .map_err(|_| ResignError::Signing)?
        .into();
    let signed =
        tracing::subscriber::with_default(NoSubscriber::default(), || sign(signable, &params));
    let (instructions, _) = signed.map_err(|_| ResignError::Signing)?.into_parts();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(HOST, host)
        .header(CONTENT_TYPE, FORM_CONTENT_TYPE)
        .header(CONTENT_LENGTH, body.len())
        .body(body)
        .map_err(|_| ResignError::Signing)?;
    let (headers, _) = instructions.into_parts();
    for header in headers {
        let mut value = HeaderValue::from_str(header.value()).map_err(|_| ResignError::Signing)?;
        value.set_sensitive(true);
        request
            .headers_mut()
            .insert(HeaderName::from_static(header.name()), value);
    }
    Ok(request)
}
