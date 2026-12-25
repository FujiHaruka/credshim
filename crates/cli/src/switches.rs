use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, bail};
use credshim_core::switch::{self, State, Status};
use credshim_mitm::{ControlAnswer, ControlRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::config::Config;
use crate::handoff::{Handoff, shell_word};

pub const TOPIC: &str = "configuration#switches";
pub const FILE: &str = "switches.json";
const TIMEOUT: Duration = Duration::from_secs(10);
const CA_VARIABLES: [&str; 3] = ["NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE", "SSL_CERT_FILE"];

pub fn defaults(config: &Config) -> anyhow::Result<BTreeMap<String, State>> {
    let entries = config
        .rules
        .iter()
        .map(|rule| ("rule", &rule.name, rule.off_by_default))
        .chain(
            config
                .oauth
                .iter()
                .map(|provider| ("oauth", &provider.name, provider.off_by_default)),
        )
        .chain(
            config
                .ssh_keys
                .iter()
                .map(|key| ("ssh_key", &key.name, key.off_by_default)),
        )
        .chain(
            config
                .aws_keys
                .iter()
                .map(|key| ("aws_key", &key.name, key.off_by_default)),
        )
        .chain(
            config
                .aws_sso_roles
                .iter()
                .map(|role| ("aws_sso_role", &role.name, role.off_by_default)),
        )
        .chain(
            config
                .aws_assume_roles
                .iter()
                .map(|role| ("aws_assume_role", &role.name, false)),
        )
        .chain(
            config
                .op_items
                .iter()
                .map(|item| ("op_item", &item.name, item.off_by_default)),
        );
    let mut defaults: BTreeMap<String, (&str, State)> = BTreeMap::new();
    for (kind, name, off_by_default) in entries {
        let state = State::by_default(off_by_default);
        if let Some((first, seen)) = defaults.insert(name.clone(), (kind, state))
            && seen != state
        {
            bail!(
                "{first} {name:?} and {kind} {name:?} share the switch {name:?}, so they must agree on off_by_default"
            );
        }
    }
    Ok(defaults
        .into_iter()
        .map(|(name, (_, state))| (name, state))
        .collect())
}

pub fn defaults_until_restart(config: &Config) -> impl Iterator<Item = (String, State)> {
    let oauth = config
        .oauth
        .iter()
        .map(|provider| (&provider.name, provider.off_by_default));
    let ssh_keys = config
        .ssh_keys
        .iter()
        .map(|key| (&key.name, key.off_by_default));
    oauth
        .chain(ssh_keys)
        .map(|(name, off_by_default)| (name.clone(), State::by_default(off_by_default)))
}

pub fn parse_duration(text: &str) -> Result<Duration, String> {
    switch::parse_duration(text)
        .ok_or_else(|| "use a number with s, m, h or d, such as 30m or 2h".to_string())
}

pub struct Change<'a> {
    pub name: &'a str,
    pub duration: Option<Duration>,
    pub reason: Option<&'a str>,
}

pub async fn enable(config_path: Option<&Path>, change: &Change<'_>) -> anyhow::Result<()> {
    let socket = match admin_socket(config_path) {
        Ok(Some(socket)) => socket,
        Ok(None) => return Err(only_admin(config_path, change)),
        Err(err) if is_permission_denied(&err) => return Err(only_admin(config_path, change)),
        Err(err) => return Err(err),
    };
    let request = set_request(change, State::On);
    let answer = match ask_socket(&socket, &request).await {
        Ok(answer) => answer,
        Err(err) if is_permission_denied(&err) => return Err(only_admin(config_path, change)),
        Err(err) => return Err(err),
    };
    print_answer(answer)
}

fn only_admin(config_path: Option<&Path>, change: &Change<'_>) -> anyhow::Error {
    anyhow::anyhow!(
        "only the admin can turn a switch on; ask the person to run: {}",
        Handoff::current().as_service(&enable_args(change), config_path)
    )
}

pub async fn disable(config_path: Option<&Path>, change: &Change<'_>) -> anyhow::Result<()> {
    if let Some(stream) = reachable_socket(config_path).await {
        let answer = ask(stream, &set_request(change, State::Off)).await?;
        return print_answer(answer);
    }
    let (proxy, ca_pem, ca_label) = proxy_and_ca()?;
    let answer = credshim_mitm::lower_switch(
        proxy,
        &ca_pem,
        &ca_label,
        change.name,
        change.duration.map(|duration| duration.as_secs()),
        change.reason,
        TIMEOUT,
    )
    .await?;
    print_answer(answer.ok_or_else(older_proxy)?)
}

pub async fn list(config_path: Option<&Path>) -> anyhow::Result<()> {
    let answer = match reachable_socket(config_path).await {
        Some(stream) => ask(stream, &ControlRequest::List).await?,
        None => {
            let (proxy, ca_pem, ca_label) = proxy_and_ca()?;
            credshim_mitm::fetch_switches(proxy, &ca_pem, &ca_label, TIMEOUT)
                .await?
                .ok_or_else(older_proxy)?
        }
    };
    print_answer(answer)
}

fn enable_args(change: &Change<'_>) -> String {
    let mut args = format!("enable {}", shell_word(change.name));
    if let Some(duration) = change.duration {
        let _ = write!(args, " --for {}", switch::format_duration(duration));
    }
    if let Some(reason) = change.reason {
        let _ = write!(args, " --reason {}", shell_word(reason));
    }
    args
}

fn set_request(change: &Change<'_>, state: State) -> ControlRequest {
    ControlRequest::Set {
        name: change.name.to_string(),
        state,
        for_secs: change.duration.map(|duration| duration.as_secs()),
        reason: change.reason.map(str::to_string),
    }
}

fn admin_socket(config_path: Option<&Path>) -> anyhow::Result<Option<PathBuf>> {
    let loaded = crate::load_config(config_path)?;
    if loaded.source.is_none() {
        return Ok(None);
    }
    loaded.config.status.socket.map(Some).context(
        "no [status] socket is configured, so the proxy takes no switch commands from the admin",
    )
}

async fn reachable_socket(config_path: Option<&Path>) -> Option<UnixStream> {
    let config = crate::config::load(config_path).ok()?.config;
    let socket = config.status.socket?;
    UnixStream::connect(&socket).await.ok()
}

async fn ask_socket(socket: &Path, request: &ControlRequest) -> anyhow::Result<ControlAnswer> {
    let stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("could not connect to {}", socket.display()))?;
    ask(stream, request).await
}

async fn ask(mut stream: UnixStream, request: &ControlRequest) -> anyhow::Result<ControlAnswer> {
    stream
        .write_all(serde_json::to_string(request)?.as_bytes())
        .await?;
    stream.shutdown().await?;
    let mut body = String::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_string(&mut body))
        .await
        .context("the proxy did not answer on its status socket")??;
    serde_json::from_str(&body).map_err(|_| older_proxy())
}

fn is_permission_denied(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

fn older_proxy() -> anyhow::Error {
    anyhow::anyhow!(
        "the proxy does not take switch commands, so it is older than this credshim; restart it: {}",
        Handoff::current().restart()
    )
}

fn proxy_and_ca() -> anyhow::Result<(SocketAddr, String, String)> {
    let proxy = crate::doctor::proxy_from_env().context(
        "HTTPS_PROXY does not name the proxy; load the proxy environment first (. /etc/credshim/env)",
    )?;
    let (variable, path) = CA_VARIABLES
        .iter()
        .find_map(|name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .map(|path| (*name, PathBuf::from(path)))
        })
        .context("none of NODE_EXTRA_CA_CERTS, AWS_CA_BUNDLE or SSL_CERT_FILE is set; load the proxy environment first (. /etc/credshim/env)")?;
    let pem = std::fs::read_to_string(&path)
        .with_context(|| format!("could not read {variable} ({})", path.display()))?;
    Ok((proxy, pem, path.display().to_string()))
}

fn print_answer(answer: ControlAnswer) -> anyhow::Result<()> {
    let now = switch::unix_secs(SystemTime::now());
    let mut out = String::new();
    match answer {
        ControlAnswer::Error { error } => bail!("the proxy refused: {error}"),
        ControlAnswer::Switch { switch } => {
            out.push_str(&describe(&switch, now));
            out.push('\n');
        }
        ControlAnswer::Switches { switches } => {
            if switches.is_empty() {
                out.push_str("no rules\n");
            }
            for switch in &switches {
                out.push_str(&describe(switch, now));
                out.push('\n');
            }
        }
    }
    std::io::stdout().write_all(out.as_bytes())?;
    Ok(())
}

fn describe(status: &Status, now: u64) -> String {
    let mut line = format!("{} {}", status.name, status.state.name());
    match status.until {
        Some(until) => {
            let left = Duration::from_secs(until.saturating_sub(now).max(1).div_ceil(60) * 60);
            let _ = write!(
                line,
                " for {} more, then {} (its default)",
                switch::format_duration(left),
                status.default.name()
            );
        }
        None => {
            let _ = write!(line, " (its default)");
        }
    }
    if let Some(reason) = &status.reason {
        let _ = write!(
            line,
            "; reason: {}",
            crate::terminal::printable(reason).trim_end()
        );
    }
    line
}
