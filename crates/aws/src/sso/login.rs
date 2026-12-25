use std::time::{Duration, Instant, SystemTime};

use credshim_secrets::{SecretStore, StoreError};

use super::SsoSession;
use super::api::{Api, ApiError, Client, DeviceAuthorization, Pkce, Token, Transport};
use super::callback::{Callback, Outcome};
use super::stored::StoredLogin;

const MIN_POLL_INTERVAL: Duration = Duration::from_secs(1);
const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);
const BROWSER_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Browser { timeout: Duration },
    DeviceCode,
}

impl Flow {
    pub fn browser() -> Self {
        Flow::Browser {
            timeout: BROWSER_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prompt {
    pub url: String,
    pub user_code: Option<String>,
    pub expires_in: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("could not reach IAM Identity Center: {0}")]
    Unreachable(String),
    #[error("IAM Identity Center refused the login ({0})")]
    Refused(String),
    #[error("the login was not approved before it expired")]
    TimedOut,
    #[error("the login was not allowed in the browser ({0})")]
    Denied(String),
    #[error("could not listen on 127.0.0.1 for the browser to come back: {0}")]
    Callback(String),
    #[error("could not save the SSO login: {0}")]
    Store(#[from] StoreError),
}

impl From<ApiError> for LoginError {
    fn from(err: ApiError) -> Self {
        match err {
            ApiError::Transport(err) => LoginError::Unreachable(err.to_string()),
            other => LoginError::Refused(other.to_string()),
        }
    }
}

pub async fn login(
    session: &SsoSession,
    transport: &dyn Transport,
    store: &dyn SecretStore,
    flow: Flow,
    show: impl FnOnce(&Prompt),
) -> Result<(), LoginError> {
    let api = Api { transport, session };
    let (client, token) = match flow {
        Flow::Browser { timeout } => browser(&api, timeout, show).await?,
        Flow::DeviceCode => device(&api, show).await?,
    };
    let stored = StoredLogin::new(client, token);
    store.set(&session.secret_name(), stored.to_secret(session))?;
    Ok(())
}

async fn browser(
    api: &Api<'_>,
    timeout: Duration,
    show: impl FnOnce(&Prompt),
) -> Result<(Client, Token), LoginError> {
    let callback = Callback::bind()
        .await
        .map_err(|err| LoginError::Callback(err.to_string()))?;
    let redirect_uri = callback.redirect_uri();
    let client = api.register_browser_client().await?;
    let pkce = Pkce::generate();
    show(&Prompt {
        url: api.authorization_url(&client, &pkce, &redirect_uri),
        user_code: None,
        expires_in: timeout,
    });
    let code = match tokio::time::timeout(timeout, callback.wait(&pkce.state)).await {
        Err(_) => return Err(LoginError::TimedOut),
        Ok(Outcome::Denied(reason)) => return Err(LoginError::Denied(reason)),
        Ok(Outcome::Code(code)) => code,
    };
    let token = api
        .create_token_from_code(&client, &code, &pkce, &redirect_uri)
        .await?;
    Ok((client, token))
}

async fn device(api: &Api<'_>, show: impl FnOnce(&Prompt)) -> Result<(Client, Token), LoginError> {
    let pending = start_device(api).await?;
    show(&pending.prompt);
    let token = poll_device(api, &pending).await?;
    Ok((pending.client, token))
}

pub struct PendingDeviceLogin {
    session: SsoSession,
    client: Client,
    authorization: DeviceAuthorization,
    prompt: Prompt,
    deadline: Instant,
}

impl std::fmt::Debug for PendingDeviceLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingDeviceLogin")
            .field("session", &self.session.name())
            .finish_non_exhaustive()
    }
}

impl PendingDeviceLogin {
    pub fn prompt(&self) -> &Prompt {
        &self.prompt
    }

    pub fn session(&self) -> &SsoSession {
        &self.session
    }

    pub async fn finish(
        self,
        transport: &dyn Transport,
        store: &dyn SecretStore,
    ) -> Result<(), LoginError> {
        let api = Api {
            transport,
            session: &self.session,
        };
        let token = poll_device(&api, &self).await?;
        let stored = StoredLogin::new(self.client, token);
        store.set(&self.session.secret_name(), stored.to_secret(&self.session))?;
        Ok(())
    }
}

pub async fn start_device_login(
    session: &SsoSession,
    transport: &dyn Transport,
) -> Result<PendingDeviceLogin, LoginError> {
    start_device(&Api { transport, session }).await
}

async fn start_device(api: &Api<'_>) -> Result<PendingDeviceLogin, LoginError> {
    let client = api.register_device_client().await?;
    let authorization = api.start_device_authorization(&client).await?;
    let prompt = Prompt {
        url: authorization
            .verification_uri_complete
            .clone()
            .unwrap_or_else(|| authorization.verification_uri.clone()),
        user_code: Some(authorization.user_code.clone()),
        expires_in: authorization.expires_in,
    };
    Ok(PendingDeviceLogin {
        session: api.session.clone(),
        deadline: Instant::now() + authorization.expires_in,
        client,
        authorization,
        prompt,
    })
}

async fn poll_device(api: &Api<'_>, pending: &PendingDeviceLogin) -> Result<Token, LoginError> {
    let mut interval = pending.authorization.interval.max(MIN_POLL_INTERVAL);
    let mut failing: Option<ApiError> = None;
    loop {
        if Instant::now() + interval > pending.deadline {
            return Err(failing.map_or(LoginError::TimedOut, LoginError::from));
        }
        tokio::time::sleep(interval).await;
        match api
            .create_token_from_device(&pending.client, &pending.authorization.device_code)
            .await
        {
            Ok(token) => return Ok(token),
            Err(err) => match err.code() {
                Some("authorization_pending") => failing = None,
                Some("slow_down") => {
                    failing = None;
                    interval += SLOW_DOWN_STEP;
                }
                Some("expired_token") => return Err(LoginError::TimedOut),
                Some("access_denied") => return Err(LoginError::Denied(err.to_string())),
                _ if err.is_transient() => failing = Some(err),
                _ => return Err(err.into()),
            },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LogoutOutcome {
    NotLoggedIn,
    Revoked,
    RemovedWithoutRevoking(String),
}

#[derive(Debug, thiserror::Error)]
pub enum LogoutError {
    #[error("could not remove the SSO login: {0}")]
    Store(#[from] StoreError),
}

pub async fn logout(
    session: &SsoSession,
    transport: &dyn Transport,
    store: &dyn SecretStore,
) -> Result<LogoutOutcome, LogoutError> {
    let name = session.secret_name();
    let Some(secret) = store.get(&name)? else {
        return Ok(LogoutOutcome::NotLoggedIn);
    };
    let revoked = match StoredLogin::from_secret(&secret, session) {
        Ok(stored) => {
            let api = Api { transport, session };
            let access_token = match &stored.token.refresh_token {
                Some(refresh_token)
                    if stored.token.expires_at <= SystemTime::now()
                        && stored.client.expires_at > SystemTime::now() =>
                {
                    api.refresh(&stored.client, refresh_token)
                        .await
                        .map_or(stored.token.access_token.clone(), |token| {
                            token.access_token
                        })
                }
                _ => stored.token.access_token.clone(),
            };
            api.logout(&access_token)
                .await
                .map_err(|err| err.to_string())
        }
        Err(err) => Err(err.to_string()),
    };
    store.remove(&name)?;
    Ok(match revoked {
        Ok(()) => LogoutOutcome::Revoked,
        Err(reason) => LogoutOutcome::RemovedWithoutRevoking(reason),
    })
}
