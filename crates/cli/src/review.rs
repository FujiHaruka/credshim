use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{BufRead, IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};

use crate::changes::{
    Marks, Proposal, config_dir_of, lock_dir, merge, now, rfc3339, section_names, summary,
    valid_config, write_replacing, write_through_links,
};
use crate::config::{self, Config};
use crate::handoff::{Handoff, shell_word};
use crate::service;
use crate::terminal::{printable, printable_lines};

pub const TOPIC: &str = "configuration#reviewing-a-proposal";

struct Target {
    config: PathBuf,
    dir: PathBuf,
    service: bool,
}

pub fn run(id: Option<&str>, reject: bool, config_path: Option<&Path>) -> anyhow::Result<()> {
    let handoff = Handoff::current();
    let target = target(&handoff, id, reject, config_path)?;
    match id {
        None => list(&target, &handoff),
        Some(id) if reject => {
            let (proposal, text) = Proposal::open(&target.dir, id)?;
            Proposal::remove(&target.dir, id)?;
            audit(&target, "reject", &proposal, &text);
            writeln!(std::io::stderr(), "rejected proposal {id}; nothing changed")?;
            Ok(())
        }
        Some(id) => apply(&target, &handoff, id),
    }
}

fn target(
    handoff: &Handoff,
    id: Option<&str>,
    reject: bool,
    config_path: Option<&Path>,
) -> anyhow::Result<Target> {
    if handoff.installed() {
        if !rustix::process::geteuid().is_root() {
            let mut args = String::from("review");
            if let Some(id) = id {
                let _ = write!(args, " {}", shell_word(id));
            }
            if reject {
                args.push_str(" --reject");
            }
            bail!(
                "`credshim review` writes the service's config and reloads it; run it with sudo, in an admin session: {}",
                handoff.as_admin(&args)
            );
        }
        let config = config_path.map_or_else(
            || Path::new(config::SERVICE_STATE_DIR).join("config.toml"),
            Path::to_path_buf,
        );
        return Ok(Target {
            dir: config_dir_of(&config),
            config,
            service: true,
        });
    }
    let config = match config_path {
        Some(path) => path.to_path_buf(),
        None => config::config_dir()?.join("config.toml"),
    };
    Ok(Target {
        dir: config_dir_of(&config),
        config,
        service: false,
    })
}

impl Target {
    fn check_link(&self) -> anyhow::Result<()> {
        if self.service && self.config.is_symlink() {
            bail!(
                "{} is a symbolic link, and `credshim review`, which runs as root, does not write through one; replace it with the file it points to",
                self.config.display()
            );
        }
        Ok(())
    }

    fn write(&self, contents: &[u8]) -> anyhow::Result<()> {
        if self.service {
            write_replacing(&self.config, contents)
        } else {
            write_through_links(&self.config, contents)
        }
    }
}

fn list(target: &Target, handoff: &Handoff) -> anyhow::Result<()> {
    let proposals = Proposal::list(&target.dir)?;
    let mut out = String::new();
    if proposals.is_empty() {
        out.push_str("No proposal is waiting.\n");
    }
    for proposal in &proposals {
        let names = Proposal::open(&target.dir, &proposal.id)
            .ok()
            .and_then(|(_, text)| config::parse(&text).ok())
            .map(|(config, _)| section_names(&config).join(", "))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{}  {}  uid {}  {}{}",
            proposal.id,
            rfc3339(proposal.at),
            proposal.by,
            names,
            proposal
                .note
                .as_deref()
                .map(|note| format!("  ({})", note.trim()))
                .unwrap_or_default()
        );
    }
    if !proposals.is_empty() {
        let _ = writeln!(
            out,
            "\nReview one with: {}\nReject one with: {}",
            handoff.as_admin("review <id>"),
            handoff.as_admin("review <id> --reject")
        );
    }
    write!(std::io::stdout(), "{}", printable_lines(&out))?;
    Ok(())
}

fn apply(target: &Target, handoff: &Handoff, id: &str) -> anyhow::Result<()> {
    target.check_link()?;
    let (proposal, text) = Proposal::open(&target.dir, id)?;
    let current = config::read(&target.config)?;
    let merged = merge(&current, &text)?;
    valid_config(&merged.text).context("the proposal no longer applies to the config")?;
    let (incoming, incoming_table) = config::parse(&text).map_err(|problem| problem.error)?;
    let (running, _) =
        config::parse(&current).map_err(|problem| problem.into_error(&target.config))?;
    let mut out = format!(
        "Proposal {id}, from uid {} at {}",
        proposal.by,
        rfc3339(proposal.at)
    );
    if let Some(note) = &proposal.note {
        let _ = write!(out, ": {}", printable(note.trim()));
    }
    out.push_str("\n\n");
    out.push_str(&summary(&incoming, &merged.replaces));
    let replaced = replaced_names(&merged.replaces);
    let now_entries: Vec<_> = crate::draft::policy_entries(&running, &Marks::load(&target.dir))
        .into_iter()
        .filter(|entry| replaced.contains(&(entry.kind.to_string(), entry.name.clone())))
        .collect();
    if !now_entries.is_empty() {
        out.push_str("What those are now:\n");
        for entry in now_entries {
            let _ = writeln!(out, "  {} {:?}: {}", entry.kind, entry.name, entry.summary);
            for detail in &entry.details {
                let _ = writeln!(out, "      {detail}");
            }
        }
    }
    write!(std::io::stdout(), "{}", printable_lines(&out))?;
    if !std::io::stdin().is_terminal() {
        bail!(
            "`credshim review` asks a person to confirm at a terminal (stdin is not a TTY); nothing changed"
        );
    }
    if !confirm(&format!("Apply proposal {id}? [y/N] "))? {
        writeln!(
            std::io::stderr(),
            "nothing changed; proposal {id} still waits"
        )?;
        return Ok(());
    }
    store_new_secrets(target, &incoming)?;
    let _lock = lock_dir(&target.dir)?;
    let current = config::read(&target.config)?;
    let merged = merge(&current, &text)?;
    valid_config(&merged.text).context("the proposal no longer applies to the config")?;
    target.write(merged.text.as_bytes())?;
    if target.service
        && let Err(err) = service::reload(false)
    {
        target
            .write(current.as_bytes())
            .context("could not put the old config back")?;
        bail!(
            "the service did not take the new config, so the old one is back and proposal {id} still waits: {err:#}"
        );
    }
    Proposal::remove(&target.dir, id)?;
    audit(target, "apply", &proposal, &text);
    let mut stderr = std::io::stderr();
    writeln!(stderr, "applied proposal {id}")?;
    if !target.service {
        writeln!(stderr, "Reload the proxy to use it: {}", handoff.reload())?;
    }
    if let Some(note) = crate::draft::restart_note(&incoming_table, handoff) {
        writeln!(stderr, "{note}")?;
    }
    for session in &incoming.aws_sso_sessions {
        writeln!(
            stderr,
            "Log in to AWS SSO session {} with a browser: {}",
            session.name,
            handoff.as_service(
                &format!("aws sso login {}", shell_word(&session.name)),
                None
            )
        )?;
    }
    for item in &incoming.op_items {
        writeln!(
            stderr,
            "Import {} from 1Password, without sudo: {}",
            item.item,
            handoff.as_person(&format!("op import {}", shell_word(&item.name)))
        )?;
    }
    Ok(())
}

fn replaced_names(replaces: &[String]) -> BTreeSet<(String, String)> {
    replaces
        .iter()
        .filter_map(|entry| entry.split_once(' '))
        .map(|(kind, name)| (kind.to_string(), name.trim_matches('"').to_string()))
        .collect()
}

pub fn confirm(prompt: &str) -> anyhow::Result<bool> {
    let mut stderr = std::io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

fn store_new_secrets(target: &Target, incoming: &Config) -> anyhow::Result<()> {
    let secrets: BTreeSet<&str> = incoming
        .rules
        .iter()
        .map(|rule| rule.secret.as_str())
        .chain(
            incoming
                .aws_keys
                .iter()
                .flat_map(|key| [key.access_key_id.as_str(), key.secret_access_key.as_str()]),
        )
        .chain(
            incoming
                .oauth
                .iter()
                .filter_map(|provider| provider.client_secret_name()),
        )
        .collect();
    let ssh_keys: BTreeSet<&str> = incoming
        .ssh_keys
        .iter()
        .map(|key| key.secret.as_str())
        .collect();
    if secrets.is_empty() && ssh_keys.is_empty() {
        return Ok(());
    }
    let stored = match stored_names(target) {
        Ok(stored) => stored,
        Err(err) => {
            let mut stderr = std::io::stderr();
            writeln!(
                stderr,
                "could not list the stored secrets ({err:#}); store any of these that are not stored yet in the secret store: {}",
                secrets
                    .iter()
                    .chain(ssh_keys.iter())
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
            return Ok(());
        }
    };
    for name in secrets.into_iter().filter(|name| !stored.contains(*name)) {
        writeln!(
            std::io::stderr(),
            "The proposal needs secret {name}, which is not stored yet."
        )?;
        as_service(target, &["secret", "set", name])?;
    }
    for name in ssh_keys.into_iter().filter(|name| !stored.contains(*name)) {
        writeln!(
            std::io::stderr(),
            "The proposal needs SSH key {name}; generating it. Register the public key below with the server."
        )?;
        as_service(target, &["ssh", "keygen", name])?;
    }
    Ok(())
}

fn stored_names(target: &Target) -> anyhow::Result<BTreeSet<String>> {
    let output = service_command(target.service, Some(&target.config), &["secret", "list"])?
        .stderr(std::process::Stdio::piped())
        .output()
        .context("could not run `credshim secret list`")?;
    if !output.status.success() {
        bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split('\t').next())
        .map(str::to_string)
        .collect())
}

fn as_service(target: &Target, args: &[&str]) -> anyhow::Result<()> {
    let status = service_command(target.service, Some(&target.config), args)?
        .status()
        .with_context(|| format!("could not run `credshim {}`", args.join(" ")))?;
    if !status.success() {
        bail!(
            "`credshim {}` failed, so nothing changed and the proposal still waits",
            args.join(" ")
        );
    }
    Ok(())
}

pub fn service_command(
    installed: bool,
    config: Option<&Path>,
    args: &[&str],
) -> anyhow::Result<Command> {
    let exe = std::env::current_exe().context("could not locate the credshim binary")?;
    let mut command = if installed {
        let mut command = Command::new("sudo");
        command
            .arg("-u")
            .arg(service::SERVICE_USER)
            .arg(format!("HOME={}", config::SERVICE_STATE_DIR))
            .arg(service::INSTALLED);
        command
    } else {
        Command::new(exe)
    };
    command.args(args);
    if let Some(config) = config {
        command.arg("--config").arg(config);
    }
    Ok(command)
}

fn audit(target: &Target, decision: &str, proposal: &Proposal, text: &str) {
    let Ok((config, _)) = config::load(Some(&target.config)).map(|loaded| (loaded.config, ()))
    else {
        return;
    };
    let Some(path) = config.audit.path else {
        return;
    };
    let rules = config::parse(text)
        .map(|(proposal, _)| section_names(&proposal).join(" "))
        .unwrap_or_default();
    let line = serde_json::json!({
        "timestamp": rfc3339(now()),
        "level": "INFO",
        "fields": {
            "message": "config",
            "ingress": "config",
            "decision": decision,
            "rules": rules,
            "proposal": proposal.id,
            "by": "admin",
        },
        "target": credshim_core::AUDIT_TARGET,
    });
    let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(&path) else {
        return;
    };
    let _ = writeln!(file, "{line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_symlinked_config_is_followed_only_when_it_is_not_the_services() {
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.path().join("kept.toml");
        let config = dir.path().join("config.toml");
        std::fs::write(&kept, "old").unwrap();
        std::os::unix::fs::symlink("kept.toml", &config).unwrap();
        let mut target = Target {
            config: config.clone(),
            dir: dir.path().to_path_buf(),
            service: true,
        };

        let err = target.check_link().unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");

        target.service = false;
        target.check_link().unwrap();
        target.write(b"new").unwrap();
        assert!(config.is_symlink());
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "new");
    }
}
