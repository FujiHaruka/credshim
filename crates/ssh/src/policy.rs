use std::fmt;

use credshim_verified::ssh;
use ssh_agent_lib::proto::extension::SessionBind;
use ssh_agent_lib::proto::{PublicCredential, SignRequest};
use ssh_agent_lib::ssh_encoding::{Decode, Encode};
use ssh_key::public::KeyData;
use ssh_key::{Fingerprint, HashAlg};

use crate::rule::{SshRule, is_plain_name};

pub const MAX_SESSION_ID_LEN: usize = 128;
pub const UNPRINTABLE_USER: &str = "<invalid>";

pub struct Connection {
    binds: ssh::Connection,
}

impl Default for Connection {
    fn default() -> Self {
        Self {
            binds: ssh::Connection::new(),
        }
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BindRefusal {
    #[error("the host signature over the session ID does not verify")]
    BadSignature,
    #[error("the connection is forwarded")]
    Forwarded,
    #[error("the connection is already bound")]
    AlreadyBound,
    #[error("an earlier bind on this connection failed")]
    Poisoned,
    #[error("the session bind could not be decoded")]
    Undecodable,
}

impl From<ssh::BindRefusal> for BindRefusal {
    fn from(refusal: ssh::BindRefusal) -> Self {
        match refusal {
            ssh::BindRefusal::BadSignature => BindRefusal::BadSignature,
            ssh::BindRefusal::Forwarded => BindRefusal::Forwarded,
            ssh::BindRefusal::AlreadyBound => BindRefusal::AlreadyBound,
            ssh::BindRefusal::Poisoned => BindRefusal::Poisoned,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    UnknownKey,
    NoSessionBind,
    BindFailed,
    Forwarded,
    HostKeyNotBound,
    NotUserAuth,
    SessionMismatch,
    UserNotAllowed,
    HostKeyMismatch,
    KeyMismatch,
    UnsupportedFlags,
    Limited,
    Off,
}

impl From<ssh::Refusal> for Refusal {
    fn from(refusal: ssh::Refusal) -> Self {
        match refusal {
            ssh::Refusal::NoSessionBind => Refusal::NoSessionBind,
            ssh::Refusal::BindFailed => Refusal::BindFailed,
            ssh::Refusal::Forwarded => Refusal::Forwarded,
            ssh::Refusal::HostKeyNotBound => Refusal::HostKeyNotBound,
            ssh::Refusal::NotUserAuth => Refusal::NotUserAuth,
            ssh::Refusal::SessionMismatch => Refusal::SessionMismatch,
            ssh::Refusal::UserNotAllowed => Refusal::UserNotAllowed,
            ssh::Refusal::KeyMismatch => Refusal::KeyMismatch,
            ssh::Refusal::HostKeyMismatch => Refusal::HostKeyMismatch,
            ssh::Refusal::UnsupportedFlags => Refusal::UnsupportedFlags,
        }
    }
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::UnknownKey => "unknown_key",
            Refusal::NoSessionBind => "no_session_bind",
            Refusal::BindFailed => "bind_failed",
            Refusal::Forwarded => "forwarded",
            Refusal::HostKeyNotBound => "host_key_not_bound",
            Refusal::NotUserAuth => "not_user_auth",
            Refusal::SessionMismatch => "session_mismatch",
            Refusal::UserNotAllowed => "user_not_allowed",
            Refusal::HostKeyMismatch => "hostbound_key_mismatch",
            Refusal::KeyMismatch => "key_mismatch",
            Refusal::UnsupportedFlags => "unsupported_flags",
            Refusal::Limited => "limited",
            Refusal::Off => "off",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AgentKey {
    pub rule: SshRule,
    pub public: KeyData,
}

#[derive(Debug)]
pub struct Decision {
    pub key: Option<usize>,
    pub host_key: Option<Fingerprint>,
    pub user: Option<String>,
    pub refusal: Option<Refusal>,
}

impl Decision {
    pub fn approved(&self) -> Option<usize> {
        self.key.filter(|_| self.refusal.is_none())
    }
}

impl Connection {
    pub fn bind(&mut self, bind: &SessionBind) -> Result<(), BindRefusal> {
        let host_key = encoded(&bind.host_key);
        let verified = host_key.is_some()
            && bind.session_id.len() <= MAX_SESSION_ID_LEN
            && bind.verify_signature().is_ok();
        self.binds
            .bind(ssh::Bind {
                host_key: host_key.unwrap_or_default(),
                session_id: bind.session_id.clone(),
                verified,
                forwarding: bind.is_forwarding,
            })
            .map_err(BindRefusal::from)
    }

    pub fn reject_undecodable_bind(&mut self) -> BindRefusal {
        self.binds.reject_undecodable();
        BindRefusal::Undecodable
    }

    pub fn decide(&self, keys: &[AgentKey], request: &SignRequest) -> Decision {
        let key = match &request.credential {
            PublicCredential::Key(key) => keys.iter().position(|k| &k.public == key),
            PublicCredential::Cert(_) => None,
        };
        let mut decision = Decision {
            key,
            host_key: None,
            user: None,
            refusal: None,
        };
        let Some((agent_key, public)) = key
            .map(|index| &keys[index])
            .and_then(|key| Some((key, encoded(&key.public)?)))
        else {
            decision.refusal = Some(Refusal::UnknownKey);
            return decision;
        };
        let host_key = self.binds.host_key().ok();
        decision.host_key = host_key.and_then(fingerprint);
        let bound = host_key.filter(|_| {
            decision
                .host_key
                .is_some_and(|fingerprint| agent_key.rule.binds_host_key(&fingerprint))
        });
        let users: Vec<&[u8]> = agent_key.rule.users().map(str::as_bytes).collect();
        let algorithm = agent_key.public.algorithm();
        let (auth, refusal) = self.binds.authorize(
            &ssh::Request {
                data: &request.data,
                key: &public,
                algorithm: algorithm.as_str().as_bytes(),
                flags: request.flags,
            },
            bound,
            &users,
        );
        decision.user = auth.map(|auth| {
            std::str::from_utf8(auth.user)
                .ok()
                .filter(|user| is_plain_name(user))
                .unwrap_or(UNPRINTABLE_USER)
                .to_string()
        });
        decision.refusal = refusal.map(Refusal::from);
        decision
    }
}

fn fingerprint(host_key: &[u8]) -> Option<Fingerprint> {
    KeyData::decode(&mut &host_key[..])
        .ok()
        .map(|key| key.fingerprint(HashAlg::Sha256))
}

fn encoded(key: &KeyData) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    key.encode(&mut out).ok()?;
    Some(out)
}
