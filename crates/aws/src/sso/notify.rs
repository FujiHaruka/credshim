use std::sync::Arc;

use bytes::Bytes;
use credshim_secrets::SecretStore;
use http::{HeaderValue, Method, Request, StatusCode, header};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use super::api::Transport;

pub const NTFY_TOPIC_SECRET: &str = "credshim-ntfy-topic";
pub const NTFY_TOKEN_SECRET: &str = "credshim-ntfy-token";
pub const DEFAULT_NTFY_SERVER: &str = "https://ntfy.sh";
pub const MIN_TOPIC_LEN: usize = 24;
const MAX_TOPIC_LEN: usize = 64;
const TOPIC_PREFIX: &str = "credshim-";

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("[ntfy] server must be an https:// URL without a query, such as {DEFAULT_NTFY_SERVER}")]
    InvalidServer,
    #[error("no ntfy topic is stored yet")]
    NoTopic,
    #[error(
        "the stored ntfy topic is not a topic name ntfy accepts (1 to {MAX_TOPIC_LEN} letters, digits, '-' or '_')"
    )]
    InvalidTopic,
    #[error(
        "the stored ntfy topic is shorter than {MIN_TOPIC_LEN} characters and no ntfy access token is stored, so others could guess it and post to it"
    )]
    GuessableTopic,
    #[error("could not read the ntfy topic from the secret store: {0}")]
    Store(String),
    #[error("could not reach the ntfy server: {0}")]
    Unreachable(String),
    #[error("the ntfy server refused the notification ({0})")]
    Refused(StatusCode),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub title: String,
    pub message: String,
    pub click: String,
}

pub struct Ntfy {
    server: http::Uri,
    store: Arc<dyn SecretStore>,
    transport: Arc<dyn Transport>,
}

impl std::fmt::Debug for Ntfy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ntfy")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

struct Credentials {
    topic: SecretString,
    token: Option<SecretString>,
}

pub fn check_server(server: &str) -> Result<http::Uri, NotifyError> {
    let uri: http::Uri = server.parse().map_err(|_| NotifyError::InvalidServer)?;
    if uri.scheme_str() != Some("https") || uri.host().is_none() || uri.query().is_some() {
        return Err(NotifyError::InvalidServer);
    }
    Ok(uri)
}

pub fn valid_topic(topic: &str) -> bool {
    (1..=MAX_TOPIC_LEN).contains(&topic.len())
        && topic
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub fn store_new_topic(store: &dyn SecretStore) -> Result<String, credshim_secrets::StoreError> {
    let topic = SecretString::from(credshim_core::dummy::generate(TOPIC_PREFIX));
    store.set(NTFY_TOPIC_SECRET, topic.clone())?;
    Ok(topic.expose_secret().to_string())
}

impl Ntfy {
    pub fn new(
        server: &str,
        store: Arc<dyn SecretStore>,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, NotifyError> {
        Ok(Self {
            server: check_server(server)?,
            store,
            transport,
        })
    }

    pub fn server(&self) -> String {
        self.server.to_string()
    }

    pub fn check(&self) -> Result<(), NotifyError> {
        self.credentials().map(|_| ())
    }

    fn credentials(&self) -> Result<Credentials, NotifyError> {
        let read = |name: &str| {
            self.store
                .get(name)
                .map_err(|err| NotifyError::Store(err.to_string()))
        };
        let topic = read(NTFY_TOPIC_SECRET)?.ok_or(NotifyError::NoTopic)?;
        let token = read(NTFY_TOKEN_SECRET)?;
        let name = topic.expose_secret();
        if !valid_topic(name) {
            return Err(NotifyError::InvalidTopic);
        }
        if token.is_none() && name.len() < MIN_TOPIC_LEN {
            return Err(NotifyError::GuessableTopic);
        }
        Ok(Credentials { topic, token })
    }

    pub async fn send(&self, notice: &Notice) -> Result<(), NotifyError> {
        let credentials = self.credentials()?;
        let body = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "topic": credentials.topic.expose_secret(),
                "title": notice.title,
                "message": notice.message,
                "click": notice.click,
                "tags": ["key"],
                "priority": 4,
            }))
            .expect("a notice always serializes"),
        );
        let host = self
            .server
            .authority()
            .map(|authority| authority.as_str().to_string())
            .ok_or(NotifyError::InvalidServer)?;
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(self.server.clone())
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = &credentials.token {
            let mut value = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
                .map_err(|_| {
                    NotifyError::Store("the ntfy access token is not a header value".into())
                })?;
            value.set_sensitive(true);
            request = request.header(header::AUTHORIZATION, value);
        }
        let request = request
            .body(Bytes::copy_from_slice(&body))
            .map_err(|_| NotifyError::InvalidServer)?;
        let response = self
            .transport
            .send(request)
            .await
            .map_err(|err| NotifyError::Unreachable(err.to_string()))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(NotifyError::Refused(response.status()))
        }
    }
}
