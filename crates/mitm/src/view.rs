//! The view socket: what the developer user may see of the running proxy (the counters, the
//! switches, the rules, the dummy keys, the pending proposals and the audit log), and the changes
//! that are harmless whoever makes them: turning a switch off, adding a preset rule with a new
//! secret, proposing a change for the admin to review, and asking for an AWS SSO login that a person
//! allows from a notification only the proxy can send. The one request it answers with real values is
//! `OpRead`, for the 1Password items the admin registered, after the read is in the audit log. It has
//! no request that turns a switch on or applies a proposal: those stay with the admin.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use credshim_aws::sso::{LoginRequestState, LoginRequestStatus, LoginRequests};
use credshim_core::switch::Status;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::audit::{Counts, Stats};
use crate::handover::Handover;
use crate::op::{Client, OpField, OpItemInfo, OpItems, OpReadRequest};
use crate::switchboard::Switchboard;

const REQUEST_WAIT: Duration = Duration::from_millis(500);
const MAX_REQUEST_BYTES: u64 = 64 << 10;
const MAX_ANSWER_BYTES: u64 = 16 << 20;
const MAX_CONNECTIONS: usize = 16;
/// Bytes read from the end of the audit log for the first page.
const AUDIT_WINDOW: u64 = 4 << 20;
/// Bytes read at most when following the audit log.
const AUDIT_CHUNK: u64 = 1 << 20;
const MAX_LINE_BYTES: usize = 64 << 10;
pub const MAX_AUDIT_ENTRIES: usize = 5000;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum ViewRequest {
    /// The counters, the switches and the rules.
    Overview,
    /// Audit log entries: the last `last` ones when `from` is absent, otherwise the ones written
    /// after the byte offset `from` (an earlier answer's `next`).
    Audit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<u64>,
        #[serde(default = "default_last")]
        last: usize,
    },
    /// Turn a switch off, or end an `enable` early: what anyone may do through the proxy.
    Off {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Add {
        preset: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        value: Handover,
        #[serde(default)]
        imported: bool,
    },
    Propose {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Keys,
    SsoLogin {
        session: String,
        #[serde(default)]
        start: bool,
    },
    OpItems,
    OpRead(OpReadRequest),
}

fn default_last() -> usize {
    200
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum ViewAnswer {
    Overview {
        now: u64,
        counts: BTreeMap<String, Counts>,
        switches: Vec<Status>,
        policy: serde_json::Value,
        audit: bool,
        #[serde(default)]
        proposals: serde_json::Value,
    },
    Audit {
        entries: Vec<serde_json::Value>,
        next: u64,
    },
    Switch {
        switch: Status,
    },
    Added {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env: Option<String>,
        dummy: String,
        notes: Vec<String>,
    },
    Proposed {
        id: String,
        summary: String,
        review: String,
    },
    Keys {
        keys: String,
    },
    SsoLogin {
        session: String,
        state: LoginRequestState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    OpItems {
        items: Vec<OpItemInfo>,
    },
    OpItem {
        item: OpItemInfo,
        fields: Vec<OpField>,
    },
    Error {
        error: String,
    },
}

pub struct AddRequest {
    pub preset: String,
    pub name: Option<String>,
    pub value: SecretString,
    pub imported: bool,
}

pub trait Changes: Send + Sync {
    fn add(&self, by: u32, request: AddRequest) -> ViewAnswer;
    fn propose(&self, by: u32, text: String, note: Option<String>) -> ViewAnswer;
    fn keys(&self) -> ViewAnswer;
    fn proposals(&self) -> serde_json::Value;
}

/// What the view socket serves. The rules are set by whoever loads the config, at start and at
/// each reload.
pub struct View {
    stats: Arc<Stats>,
    board: Arc<Switchboard>,
    audit: Option<PathBuf>,
    policy: RwLock<serde_json::Value>,
    clients: Vec<u32>,
    changes: Option<Arc<dyn Changes>>,
    sso_logins: Option<(Arc<LoginRequests>, tokio::runtime::Handle)>,
    op: Option<Arc<dyn OpItems>>,
}

impl View {
    pub fn new(stats: Arc<Stats>, board: Arc<Switchboard>, audit: Option<PathBuf>) -> Self {
        Self {
            stats,
            board,
            audit,
            policy: RwLock::new(serde_json::Value::Null),
            clients: Vec::new(),
            changes: None,
            sso_logins: None,
            op: None,
        }
    }

    pub fn with_op_items(mut self, items: Arc<dyn OpItems>) -> Self {
        self.op = Some(items);
        self
    }

    pub fn with_sso_logins(
        mut self,
        requests: Arc<LoginRequests>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        self.sso_logins = Some((requests, runtime));
        self
    }

    pub fn with_changes(mut self, changes: Arc<dyn Changes>) -> Self {
        self.changes = Some(changes);
        self
    }

    /// Users, besides the proxy's own and root, that may connect.
    pub fn with_clients(mut self, clients: Vec<u32>) -> Self {
        self.clients = clients;
        self
    }

    pub fn set_policy(&self, policy: serde_json::Value) {
        *self
            .policy
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = policy;
    }

    fn policy(&self) -> serde_json::Value {
        self.policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn answer(&self, client: Client, request: ViewRequest) -> ViewAnswer {
        let by = client.uid;
        match request {
            ViewRequest::OpItems => match &self.op {
                Some(op) => op.list(),
                None => no_op_items(),
            },
            ViewRequest::OpRead(request) => match &self.op {
                Some(op) => op.read(client, request),
                None => no_op_items(),
            },
            ViewRequest::Overview => ViewAnswer::Overview {
                now: SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs()),
                counts: self.stats.snapshot(),
                switches: self.board.list(),
                policy: self.policy(),
                audit: self.audit.is_some(),
                proposals: self
                    .changes
                    .as_ref()
                    .map_or(serde_json::Value::Array(Vec::new()), |changes| {
                        changes.proposals()
                    }),
            },
            ViewRequest::Add {
                preset,
                name,
                value,
                imported,
            } => match &self.changes {
                Some(changes) => changes.add(
                    by,
                    AddRequest {
                        preset,
                        name,
                        value: value.into_secret(),
                        imported,
                    },
                ),
                None => no_changes(),
            },
            ViewRequest::Propose { text, note } => match &self.changes {
                Some(changes) => changes.propose(by, text, note),
                None => no_changes(),
            },
            ViewRequest::Keys => match &self.changes {
                Some(changes) => changes.keys(),
                None => no_changes(),
            },
            ViewRequest::SsoLogin { session, start } => self.sso_login(by, &session, start),
            ViewRequest::Audit { from, last } => match &self.audit {
                None => ViewAnswer::Error {
                    error: "no [audit] path is configured, so there is no audit log to show"
                        .to_string(),
                },
                Some(path) => match read_audit(path, from, last.min(MAX_AUDIT_ENTRIES)) {
                    Ok((entries, next)) => ViewAnswer::Audit { entries, next },
                    Err(err) if err.kind() == io::ErrorKind::NotFound => ViewAnswer::Audit {
                        entries: Vec::new(),
                        next: 0,
                    },
                    Err(err) => ViewAnswer::Error {
                        error: format!("could not read the audit log: {err}"),
                    },
                },
            },
            ViewRequest::Off {
                name,
                for_secs,
                reason,
            } => match self
                .board
                .lower(&name, for_secs.map(Duration::from_secs), reason.as_deref())
            {
                Ok(switch) => ViewAnswer::Switch { switch },
                Err(err) => ViewAnswer::Error {
                    error: err.to_string(),
                },
            },
        }
    }

    fn sso_login(&self, by: u32, session: &str, start: bool) -> ViewAnswer {
        let Some((requests, runtime)) = &self.sso_logins else {
            return ViewAnswer::Error {
                error:
                    "this proxy takes no AWS SSO login requests: the admin has not set up [ntfy]"
                        .to_string(),
            };
        };
        let answered = runtime.block_on(async {
            if start {
                requests.request(by, session).await
            } else {
                requests.status(session).await
            }
        });
        match answered {
            Ok(status) => sso_login_answer(status),
            Err(err) => ViewAnswer::Error {
                error: err.to_string(),
            },
        }
    }

    fn admits(&self, uid: u32, own: u32) -> bool {
        uid == own || uid == 0 || self.clients.contains(&uid)
    }
}

fn sso_login_answer(status: LoginRequestStatus) -> ViewAnswer {
    ViewAnswer::SsoLogin {
        session: status.session,
        state: status.state,
        expires_in: status.expires_in.map(|left| left.as_secs()),
        reason: status.reason,
    }
}

fn no_op_items() -> ViewAnswer {
    ViewAnswer::Error {
        error: "this proxy serves no 1Password items".to_string(),
    }
}

fn no_changes() -> ViewAnswer {
    ViewAnswer::Error {
        error: "this proxy takes no config changes through its view socket".to_string(),
    }
}

/// Reads complete lines of the audit log. Without `from`, the last `last` entries; with it, the
/// entries after that byte offset, starting over when the log has become shorter (it was
/// rotated). Returns the entries and the offset to ask from next.
fn read_audit(
    path: &Path,
    from: Option<u64>,
    last: usize,
) -> io::Result<(Vec<serde_json::Value>, u64)> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let following = from.is_some();
    let start = match from {
        Some(from) if from <= len => from,
        Some(_) => 0,
        None => len.saturating_sub(AUDIT_WINDOW),
    };
    let end = if following {
        len.min(start + AUDIT_CHUNK)
    } else {
        len
    };
    file.seek(SeekFrom::Start(start))?;
    let mut buffer = Vec::new();
    file.take(end - start).read_to_end(&mut buffer)?;
    let mut begin = 0;
    if !following && start > 0 {
        match buffer.iter().position(|byte| *byte == b'\n') {
            Some(newline) => begin = newline + 1,
            None => return Ok((Vec::new(), len)),
        }
    }
    let complete = match buffer.iter().rposition(|byte| *byte == b'\n') {
        Some(newline) if newline >= begin => newline + 1,
        // A line longer than a whole chunk: skip what was read of it.
        _ if following && buffer.len() as u64 == AUDIT_CHUNK => {
            return Ok((Vec::new(), end));
        }
        _ => return Ok((Vec::new(), start + begin as u64)),
    };
    let mut entries: Vec<serde_json::Value> = buffer[begin..complete]
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty() && line.len() <= MAX_LINE_BYTES)
        .filter_map(|line| serde_json::from_slice(line).ok())
        .collect();
    if !following && entries.len() > last {
        entries.drain(..entries.len() - last);
    }
    Ok((entries, start + complete as u64))
}

pub fn serve_view(path: &Path, view: Arc<View>) -> io::Result<JoinHandle<()>> {
    match std::fs::symlink_metadata(path) {
        Ok(existing) if existing.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(path)?;
    let own = rustix::process::geteuid().as_raw();
    let mode = if view.clients.iter().all(|uid| *uid == own) {
        0o600
    } else {
        0o666
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    tracing::info!(socket = %path.display(), "view socket listening");
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(crate::proxy::ACCEPT_RETRY_DELAY).await;
                continue;
            };
            let client = match stream.peer_cred() {
                Ok(peer) if view.admits(peer.uid(), own) => Client {
                    uid: peer.uid(),
                    pid: peer.pid(),
                },
                Ok(peer) => {
                    tracing::warn!(
                        uid = peer.uid(),
                        "view socket connection refused: uid is not in [view] client_uids"
                    );
                    continue;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "view socket connection refused: peer credentials unavailable");
                    continue;
                }
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                tracing::warn!("view socket connection refused: {MAX_CONNECTIONS} already open");
                continue;
            };
            let view = view.clone();
            tokio::spawn(async move {
                serve_one(stream, client, &view).await;
                drop(slot);
            });
        }
    }))
}

async fn serve_one(mut stream: UnixStream, client: Client, view: &Arc<View>) {
    let mut request = Vec::new();
    let read = tokio::time::timeout(
        REQUEST_WAIT,
        (&mut stream)
            .take(MAX_REQUEST_BYTES)
            .read_to_end(&mut request),
    )
    .await;
    let answer = match read {
        Ok(Ok(_)) => match serde_json::from_slice::<ViewRequest>(&request) {
            Ok(request) => {
                let view = view.clone();
                tokio::task::spawn_blocking(move || view.answer(client, request))
                    .await
                    .unwrap_or_else(|err| ViewAnswer::Error {
                        error: format!("the request failed: {err}"),
                    })
            }
            Err(err) => ViewAnswer::Error {
                error: format!("the request is not valid: {err}"),
            },
        },
        _ => ViewAnswer::Error {
            error: "no request arrived".to_string(),
        },
    };
    let mut body = Zeroizing::new(serde_json::to_vec(&answer).unwrap_or_default());
    body.push(b'\n');
    let _ = stream.write_all(&body).await;
    let _ = stream.shutdown().await;
}

/// Sends one request to the view socket and reads its answer.
pub async fn ask_view(path: &Path, request: &ViewRequest) -> io::Result<ViewAnswer> {
    let mut stream = UnixStream::connect(path).await?;
    stream.write_all(&serde_json::to_vec(request)?).await?;
    stream.shutdown().await?;
    let mut body = Zeroizing::new(Vec::new());
    (&mut stream)
        .take(MAX_ANSWER_BYTES)
        .read_to_end(&mut body)
        .await?;
    if body.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the view socket closed the connection without an answer; is this user in [view] client_uids?",
        ));
    }
    serde_json::from_slice(&body).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}
