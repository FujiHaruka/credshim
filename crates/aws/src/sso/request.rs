use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use credshim_core::AUDIT_TARGET;
use credshim_secrets::SecretStore;
use serde::{Deserialize, Serialize};

use super::api::Transport;
use super::login::{LoginError, PendingDeviceLogin, start_device_login};
use super::notify::{Notice, NotifyError, Ntfy};
use super::provider::SsoProvider;

pub const REQUEST_COOLDOWN: Duration = Duration::from_secs(60);
const KEEP_OUTCOME: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginRequestState {
    LoggedIn,
    Pending,
    Failed,
    NotRequested,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginRequestStatus {
    pub session: String,
    pub state: LoginRequestState,
    pub expires_in: Option<Duration>,
    pub reason: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum LoginRequestError {
    #[error("no [[aws_sso_role]] uses an [[aws_sso_session]] named {0:?}")]
    UnknownSession(String),
    #[error(
        "the last login for AWS SSO session {session:?} ended less than {} seconds ago; ask again in {wait} seconds",
        REQUEST_COOLDOWN.as_secs()
    )]
    TooSoon { session: String, wait: u64 },
    #[error("could not send the notification, so no login was started: {0}")]
    Notify(#[from] NotifyError),
    #[error("could not start the login with IAM Identity Center: {0}")]
    Login(#[from] LoginError),
}

enum Progress {
    Pending { expires_at: Instant },
    Done(Result<(), String>),
}

struct Requested {
    at: Instant,
    progress: Progress,
}

pub struct LoginRequests {
    provider: RwLock<Option<Arc<SsoProvider>>>,
    ntfy: Ntfy,
    store: Arc<dyn SecretStore>,
    transport: Arc<dyn Transport>,
    requested: Mutex<HashMap<String, Requested>>,
    starting: tokio::sync::Mutex<()>,
    cooldown: Duration,
}

impl std::fmt::Debug for LoginRequests {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequests")
            .field("ntfy", &self.ntfy)
            .finish_non_exhaustive()
    }
}

impl LoginRequests {
    pub fn new(ntfy: Ntfy, store: Arc<dyn SecretStore>, transport: Arc<dyn Transport>) -> Self {
        Self {
            provider: RwLock::new(None),
            ntfy,
            store,
            transport,
            requested: Mutex::default(),
            starting: tokio::sync::Mutex::const_new(()),
            cooldown: REQUEST_COOLDOWN,
        }
    }

    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    pub fn set_provider(&self, provider: Option<Arc<SsoProvider>>) {
        *self
            .provider
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = provider;
    }

    fn provider_for(&self, session: &str) -> Result<Arc<SsoProvider>, LoginRequestError> {
        self.provider
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .filter(|provider| provider.session_named(session).is_some())
            .ok_or_else(|| LoginRequestError::UnknownSession(session.to_string()))
    }

    fn requested(&self) -> std::sync::MutexGuard<'_, HashMap<String, Requested>> {
        self.requested
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn pending(&self, session: &str) -> Option<LoginRequestStatus> {
        let now = Instant::now();
        let requested = self.requested();
        match requested.get(session).map(|entry| &entry.progress) {
            Some(Progress::Pending { expires_at }) if *expires_at > now => {
                Some(LoginRequestStatus {
                    session: session.to_string(),
                    state: LoginRequestState::Pending,
                    expires_in: Some(*expires_at - now),
                    reason: None,
                })
            }
            _ => None,
        }
    }

    pub async fn status(&self, session: &str) -> Result<LoginRequestStatus, LoginRequestError> {
        let provider = self.provider_for(session)?;
        if let Some(pending) = self.pending(session) {
            return Ok(pending);
        }
        if !provider.needs_login(session).await {
            return Ok(logged_in(session));
        }
        let failed = self
            .requested()
            .get(session)
            .and_then(|entry| match &entry.progress {
                Progress::Done(Err(reason)) if entry.at.elapsed() < KEEP_OUTCOME => {
                    Some(reason.clone())
                }
                _ => None,
            });
        Ok(LoginRequestStatus {
            session: session.to_string(),
            state: if failed.is_some() {
                LoginRequestState::Failed
            } else {
                LoginRequestState::NotRequested
            },
            expires_in: None,
            reason: failed,
        })
    }

    pub async fn request(
        self: &Arc<Self>,
        by: u32,
        session: &str,
    ) -> Result<LoginRequestStatus, LoginRequestError> {
        let _starting = self.starting.lock().await;
        let provider = self.provider_for(session)?;
        if let Some(pending) = self.pending(session) {
            return Ok(pending);
        }
        if !provider.needs_login(session).await {
            return Ok(logged_in(session));
        }
        let since = self
            .requested()
            .get(session)
            .map(|entry| entry.at.elapsed());
        if let Some(since) = since
            && since < self.cooldown
        {
            return Err(LoginRequestError::TooSoon {
                session: session.to_string(),
                wait: (self.cooldown - since).as_secs().max(1),
            });
        }
        self.ntfy.check()?;
        let sso_session = provider
            .session_named(session)
            .cloned()
            .ok_or_else(|| LoginRequestError::UnknownSession(session.to_string()))?;
        let started = start_device_login(&sso_session, self.transport.as_ref()).await;
        let pending = match started {
            Ok(pending) => pending,
            Err(err) => {
                audit(session, by, "failed", &err.to_string());
                return Err(err.into());
            }
        };
        if let Err(err) = self.ntfy.send(&notice(&pending, by)).await {
            audit(session, by, "failed", &err.to_string());
            return Err(err.into());
        }
        let expires_in = pending.prompt().expires_in;
        self.requested().insert(
            session.to_string(),
            Requested {
                at: Instant::now(),
                progress: Progress::Pending {
                    expires_at: Instant::now() + expires_in,
                },
            },
        );
        audit(session, by, "requested", "");
        let requests = self.clone();
        let name = session.to_string();
        tokio::spawn(async move {
            requests.finish(by, name, pending).await;
        });
        Ok(LoginRequestStatus {
            session: session.to_string(),
            state: LoginRequestState::Pending,
            expires_in: Some(expires_in),
            reason: None,
        })
    }

    async fn finish(&self, by: u32, session: String, pending: PendingDeviceLogin) {
        let finished = pending
            .finish(self.transport.as_ref(), self.store.as_ref())
            .await
            .map_err(|err| err.to_string());
        match &finished {
            Ok(()) => audit(&session, by, "logged_in", ""),
            Err(reason) => {
                tracing::warn!(%session, error = %reason, "the AWS SSO login asked for through ntfy did not finish");
                audit(&session, by, "failed", reason);
            }
        }
        if let Some(entry) = self.requested().get_mut(&session) {
            entry.at = Instant::now();
            entry.progress = Progress::Done(finished);
        }
    }
}

fn logged_in(session: &str) -> LoginRequestStatus {
    LoginRequestStatus {
        session: session.to_string(),
        state: LoginRequestState::LoggedIn,
        expires_in: None,
        reason: None,
    }
}

fn notice(pending: &PendingDeviceLogin, by: u32) -> Notice {
    let prompt = pending.prompt();
    let session = pending.session();
    let code = prompt.user_code.as_deref().unwrap_or("-");
    Notice {
        title: format!("AWS SSO login: {}", session.name()),
        message: format!(
            "CredShim asks you to allow a login to AWS SSO session {name} ({start_url}), asked for by uid {by}. Allow it only if the AWS page shows the code {code}, and only from this notification: ignore links to AWS sent any other way. It expires in {minutes} minutes.",
            name = session.name(),
            start_url = session.start_url(),
            minutes = prompt.expires_in.as_secs().div_ceil(60),
        ),
        click: prompt.url.clone(),
    }
}

fn audit(session: &str, by: u32, decision: &str, reason: &str) {
    tracing::info!(
        target: AUDIT_TARGET,
        ingress = "sso_login",
        rules = session,
        decision,
        reason,
        by = format!("uid {by}"),
        "sso login"
    );
}
