use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use credshim_core::ScrubSource;
use http::{HeaderValue, Response, StatusCode, header};
use secrecy::SecretString;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use zeroize::Zeroizing;

use crate::ledger::ScrubLedger;
use crate::refusal::xml_escape;
use crate::resign::{AwsCredentials, SCRUBBED_SECRET, signed_sts_request};
use crate::rule::AssumedRole;
use crate::sso::{CredentialError, Transport};

pub const OPERATION: &str = "AssumeRole";
pub const PARAMETERS: [&str; 5] = [
    "Action",
    "Version",
    "RoleArn",
    "RoleSessionName",
    "DurationSeconds",
];
pub const DUMMY_SECRET_ACCESS_KEY: &str = "credshim-dummy-secret-access-key";
pub const DUMMY_SESSION_TOKEN: &str = "credshim-dummy-session-token";
const STS_VERSION: &str = "2011-06-15";
pub const REFRESH_BEFORE: Duration = Duration::from_secs(16 * 60);
const RETRY_AFTER: Duration = Duration::from_secs(5);
const MAX_MESSAGE: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssumedUser {
    pub arn: String,
    pub id: String,
}

#[derive(Clone)]
pub struct Assumed {
    pub credentials: Arc<AwsCredentials>,
    pub expiration: SystemTime,
    pub user: AssumedUser,
}

struct Slot {
    role: AssumedRole,
    dummy: String,
    state: tokio::sync::Mutex<State>,
}

#[derive(Default)]
struct State {
    cached: Option<Assumed>,
    failed: Option<(Instant, CredentialError)>,
}

pub struct AssumeProvider {
    roles: HashMap<String, Slot>,
    transport: Arc<dyn Transport>,
    refresh_before: Duration,
    ledger: ScrubLedger,
}

impl std::fmt::Debug for AssumeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssumeProvider")
            .field("roles", &self.roles.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl AssumeProvider {
    pub fn new(
        roles: impl IntoIterator<Item = (String, AssumedRole, String)>,
        transport: Arc<dyn Transport>,
        refresh_before: Duration,
    ) -> Self {
        Self {
            roles: roles
                .into_iter()
                .map(|(rule, role, dummy)| {
                    (
                        rule,
                        Slot {
                            role,
                            dummy,
                            state: tokio::sync::Mutex::default(),
                        },
                    )
                })
                .collect(),
            transport,
            refresh_before,
            ledger: ScrubLedger::default(),
        }
    }

    pub async fn credentials<F, Fut>(
        &self,
        rule: &str,
        source: F,
    ) -> Result<Assumed, CredentialError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<AwsCredentials>, CredentialError>>,
    {
        let slot = self
            .roles
            .get(rule)
            .ok_or_else(|| CredentialError::NotLoaded(rule.to_string()))?;
        let mut state = slot.state.lock().await;
        let now = SystemTime::now();
        let usable = state
            .cached
            .as_ref()
            .filter(|cached| cached.expiration > now)
            .cloned();
        if let Some(cached) = &usable
            && cached.expiration > now + self.refresh_before.min(slot.role.duration / 2)
        {
            return Ok(cached.clone());
        }
        let recent_failure = state
            .failed
            .as_ref()
            .filter(|(at, _)| at.elapsed() < RETRY_AFTER)
            .map(|(_, err)| err.clone());
        let fetched = match recent_failure {
            Some(err) => Err(err),
            None => {
                let fetched = match source().await {
                    Ok(source) => self.fetch(&slot.role, &source).await,
                    Err(err) => Err(err),
                };
                state.failed = fetched
                    .as_ref()
                    .err()
                    .map(|err| (Instant::now(), err.clone()));
                fetched
            }
        };
        let fresh = match fetched {
            Ok(fresh) => fresh,
            Err(err) if err.is_transient() => {
                return match usable {
                    Some(cached) => {
                        tracing::warn!(%rule, error = %err, "keeping assumed role credentials that are about to expire");
                        Ok(cached)
                    }
                    None => Err(err),
                };
            }
            Err(err) => return Err(err),
        };
        self.ledger.record(
            format!("assume:{rule}"),
            vec![
                (fresh.access_key_id.clone(), slot.dummy.clone()),
                (fresh.secret_access_key.clone(), SCRUBBED_SECRET.to_string()),
                (fresh.session_token.clone(), SCRUBBED_SECRET.to_string()),
            ],
        );
        let assumed = Assumed {
            credentials: Arc::new(
                AwsCredentials::new(
                    fresh.access_key_id,
                    fresh.secret_access_key,
                    Some(fresh.session_token),
                )
                .map_err(|_| {
                    unavailable(&slot.role, "STS returned credentials credshim cannot use")
                })?,
            ),
            expiration: fresh.expiration,
            user: fresh.user,
        };
        state.cached = Some(assumed.clone());
        tracing::info!(%rule, role_arn = %slot.role.role_arn, "assumed the role through STS");
        Ok(assumed)
    }

    async fn fetch(
        &self,
        role: &AssumedRole,
        source: &AwsCredentials,
    ) -> Result<Fetched, CredentialError> {
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair("Action", OPERATION)
            .append_pair("Version", STS_VERSION)
            .append_pair("RoleArn", &role.role_arn)
            .append_pair("RoleSessionName", &role.session_name)
            .append_pair("DurationSeconds", &role.duration.as_secs().to_string())
            .finish();
        let request = signed_sts_request(
            source,
            &role.sts_host(),
            role.sts_region(),
            Bytes::from(body),
            SystemTime::now(),
        )
        .map_err(|_| unavailable(role, "the AssumeRole request could not be signed"))?;
        let response = self
            .transport
            .send(request)
            .await
            .map_err(|err| unavailable(role, &err.to_string()))?;
        parse(role, &response)
    }
}

impl ScrubSource for AssumeProvider {
    fn generation(&self) -> u64 {
        self.ledger.generation()
    }

    fn pairs(&self) -> Vec<(SecretString, String)> {
        self.ledger.pairs()
    }
}

struct Fetched {
    access_key_id: SecretString,
    secret_access_key: SecretString,
    session_token: SecretString,
    expiration: SystemTime,
    user: AssumedUser,
}

fn unavailable(role: &AssumedRole, reason: &str) -> CredentialError {
    CredentialError::RoleUnavailable {
        role_arn: role.role_arn.clone(),
        reason: reason.to_string(),
    }
}

fn parse(role: &AssumedRole, response: &Response<Bytes>) -> Result<Fetched, CredentialError> {
    let status = response.status();
    let body = Zeroizing::new(String::from_utf8_lossy(response.body()).into_owned());
    if !status.is_success() {
        let code = xml_text(&body, "Code").unwrap_or_default();
        let throttled = status == StatusCode::TOO_MANY_REQUESTS || code == "Throttling";
        if status.is_client_error() && !throttled {
            return Err(CredentialError::RoleRefused {
                role_arn: role.role_arn.clone(),
                status,
                code,
                message: xml_text(&body, "Message")
                    .unwrap_or_default()
                    .chars()
                    .take(MAX_MESSAGE)
                    .collect(),
            });
        }
        return Err(unavailable(role, &format!("STS answered {status} {code}")));
    }
    let malformed = || {
        unavailable(
            role,
            "STS sent an AssumeRole response credshim could not read",
        )
    };
    let field = |name: &str| xml_text(&body, name).ok_or_else(malformed);
    let expiration = OffsetDateTime::parse(&field("Expiration")?, &Rfc3339)
        .map_err(|_| malformed())?
        .into();
    Ok(Fetched {
        access_key_id: SecretString::from(field("AccessKeyId")?),
        secret_access_key: SecretString::from(field("SecretAccessKey")?),
        session_token: SecretString::from(field("SessionToken")?),
        expiration,
        user: AssumedUser {
            arn: field("Arn")?,
            id: field("AssumedRoleId")?,
        },
    })
}

fn xml_text(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = text.find(&open)? + open.len();
    let end = start + text[start..].find(&format!("</{tag}>"))?;
    Some(
        text[start..end]
            .trim()
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

pub fn answer(dummy: &str, assumed: &Assumed) -> Response<Bytes> {
    let expiration = OffsetDateTime::from(assumed.expiration)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
        ))
        .unwrap_or_default();
    let xml = format!(
        "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/{STS_VERSION}/\"><AssumeRoleResult><AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser><Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{DUMMY_SECRET_ACCESS_KEY}</SecretAccessKey><SessionToken>{DUMMY_SESSION_TOKEN}</SessionToken><Expiration>{expiration}</Expiration></Credentials></AssumeRoleResult><ResponseMetadata><RequestId>credshim</RequestId></ResponseMetadata></AssumeRoleResponse>",
        xml_escape(&assumed.user.id),
        xml_escape(&assumed.user.arn),
        xml_escape(dummy),
    );
    let mut response = Response::new(Bytes::from(xml));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/xml"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
