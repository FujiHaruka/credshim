use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use credshim_core::switch::{State, Status};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

use crate::audit::Stats;
use crate::switchboard::Switchboard;

const REQUEST_WAIT: Duration = Duration::from_millis(500);
const MAX_REQUEST_BYTES: u64 = 4096;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    List,
    Set {
        name: String,
        state: State,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum ControlAnswer {
    Switches { switches: Vec<Status> },
    Switch { switch: Status },
    Error { error: String },
}

pub fn serve_status(
    path: &Path,
    stats: Arc<Stats>,
    board: Arc<Switchboard>,
) -> io::Result<JoinHandle<()>> {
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
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let path: PathBuf = path.to_path_buf();
    tracing::info!(socket = %path.display(), "status socket listening");
    let own = rustix::process::geteuid().as_raw();
    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(crate::proxy::ACCEPT_RETRY_DELAY).await;
                continue;
            };
            match stream.peer_cred() {
                Ok(peer) if peer.uid() == own || peer.uid() == 0 => {}
                Ok(peer) => {
                    tracing::warn!(
                        uid = peer.uid(),
                        "status socket connection refused: only the proxy's own user and root may use it"
                    );
                    continue;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "status socket connection refused: peer credentials unavailable");
                    continue;
                }
            }
            let stats = stats.clone();
            let board = board.clone();
            tokio::spawn(async move { answer(stream, &stats, &board).await });
        }
    }))
}

async fn answer(mut stream: UnixStream, stats: &Stats, board: &Switchboard) {
    let mut request = Vec::new();
    let read = tokio::time::timeout(
        REQUEST_WAIT,
        (&mut stream)
            .take(MAX_REQUEST_BYTES)
            .read_to_end(&mut request),
    )
    .await;
    let body = match read {
        Ok(Ok(_)) if !request.is_empty() => control(&request, board),
        _ => stats.to_json(),
    };
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn control(request: &[u8], board: &Switchboard) -> String {
    let answer = match serde_json::from_slice::<ControlRequest>(request) {
        Err(err) => ControlAnswer::Error {
            error: format!("the request is not valid: {err}"),
        },
        Ok(ControlRequest::List) => ControlAnswer::Switches {
            switches: board.list(),
        },
        Ok(ControlRequest::Set {
            name,
            state,
            for_secs,
            reason,
        }) => match board.set(
            &name,
            state,
            for_secs.map(Duration::from_secs),
            reason.as_deref(),
        ) {
            Ok(switch) => ControlAnswer::Switch { switch },
            Err(err) => ControlAnswer::Error {
                error: err.to_string(),
            },
        },
    };
    let mut text = serde_json::to_string(&answer).unwrap_or_default();
    text.push('\n');
    text
}
