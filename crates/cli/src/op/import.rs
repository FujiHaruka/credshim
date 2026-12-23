use std::collections::BTreeMap;
use std::io::{IsTerminal, Read as _, Write as _};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::broker::AuditLog;
use super::item::{StoredItem, labels};
use super::{INGRESS, ItemRef, OpItemSpec, is_private_vault, same, secret_name};
use crate::handoff::{Handoff, shell_word};
use crate::review::{confirm, service_command};
use crate::terminal::printable;

const MAX_ITEM_BYTES: u64 = 1 << 20;
const PERSONAL: &str = "PERSONAL";
const EMPLOYEE_VAULT: &str = "employee";
const ROOT_GROUP: u32 = 0;
const MACOS_ADMIN_GROUP: u32 = 80;

#[derive(Serialize, Deserialize)]
struct Planned {
    name: String,
    item: String,
}

#[derive(Deserialize)]
struct VaultDetails {
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
}

pub fn import(
    names: &[String],
    all: bool,
    op: Option<PathBuf>,
    account: Option<&str>,
    config: Option<&Path>,
) -> anyhow::Result<()> {
    let handoff = Handoff::current();
    ensure!(
        all || !names.is_empty(),
        "name the [[op_item]] to import, or pass --all"
    );
    if !std::io::stdin().is_terminal() {
        let what = if all {
            "--all".to_string()
        } else {
            names
                .iter()
                .map(|name| shell_word(name))
                .collect::<Vec<_>>()
                .join(" ")
        };
        bail!(
            "`credshim op import` reads real values from 1Password, so a person runs it at a terminal (stdin is not a TTY); ask them to run, in an admin session: {}",
            handoff.as_person(&format!("op import {what}"))
        );
    }
    if handoff.installed() && rustix::process::geteuid().is_root() {
        bail!(
            "run `credshim op import` without sudo, so 1Password asks you to unlock it; it calls sudo itself to store the values"
        );
    }
    let op = match op {
        Some(op) => op,
        None => credshim_secrets::find_in_path("op")
            .context("1Password's op command is not on PATH; install it, or name it with --op")?,
    };
    check_program(&op)?;
    let planned = planned(&handoff, names, config)?;
    let source = Source {
        op: &op,
        account,
        vaults: BTreeMap::new(),
    };
    let failed = import_each(source, &handoff, &planned, config)?;
    if !failed.is_empty() {
        bail!("not imported: {}", failed.join(", "));
    }
    Ok(())
}

fn import_each(
    mut source: Source<'_>,
    handoff: &Handoff,
    planned: &[Planned],
    config: Option<&Path>,
) -> anyhow::Result<Vec<String>> {
    let mut stderr = std::io::stderr();
    if planned.is_empty() {
        writeln!(stderr, "the config has no [[op_item]]")?;
    }
    let mut failed = Vec::new();
    for Planned { name, item } in planned {
        writeln!(stderr, "{name}: reading {}", printable(item))?;
        match source.import(handoff, name, item, config) {
            Ok(true) => {}
            Ok(false) => {
                writeln!(stderr, "{name}: skipped")?;
                failed.push(name.clone());
            }
            Err(err) => {
                writeln!(stderr, "{name}: {}", printable(&format!("{err:#}")))?;
                failed.push(name.clone());
            }
        }
    }
    Ok(failed)
}

fn planned(
    handoff: &Handoff,
    names: &[String],
    config: Option<&Path>,
) -> anyhow::Result<Vec<Planned>> {
    let mut args = vec!["op", "plan"];
    args.extend(names.iter().map(String::as_str));
    let output = service_command(handoff.installed(), config, &args)?
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .context("could not run credshim as the service user")?;
    ensure!(
        output.status.success(),
        "could not read which items to import"
    );
    serde_json::from_slice(&output.stdout).context("could not read which items to import")
}

struct Source<'a> {
    op: &'a Path,
    account: Option<&'a str>,
    vaults: BTreeMap<String, bool>,
}

impl Source<'_> {
    fn import(
        &mut self,
        handoff: &Handoff,
        name: &str,
        item: &str,
        config: Option<&Path>,
    ) -> anyhow::Result<bool> {
        let reference = ItemRef::parse(item)?;
        let exported = self.op(&[
            "item",
            "get",
            &format!("--vault={}", reference.vault),
            "--format=json",
            "--reveal",
            "--",
            &reference.item,
        ])?;
        let item = StoredItem::from_export(&exported)?;
        if !self.may_leave(&item)? {
            return Ok(false);
        }
        let mut child = service_command(handoff.installed(), config, &["op", "store", name])?
            .stdin(Stdio::piped())
            .spawn()
            .context("could not run credshim as the service user")?;
        let sent = child
            .stdin
            .take()
            .context("no pipe to the service user")?
            .write_all(&item.to_json()?);
        let status = child.wait()?;
        ensure!(status.success(), "the values were not stored");
        sent.context("could not hand over the values")?;
        Ok(true)
    }

    fn may_leave(&mut self, item: &StoredItem) -> anyhow::Result<bool> {
        if let Some(allowed) = self.vaults.get(&item.vault.id) {
            return Ok(*allowed);
        }
        let details: VaultDetails = serde_json::from_slice(&self.op(&[
            "vault",
            "get",
            "--format=json",
            "--",
            &item.vault.id,
        ])?)
        .context("op printed something other than a vault")?;
        ensure!(
            !details.kind.is_empty(),
            "op did not say what kind of vault this is, so it cannot be told from a private one"
        );
        let personal = details.kind == PERSONAL;
        if is_private_vault(&details.name) || (personal && !same(&details.name, EMPLOYEE_VAULT)) {
            bail!(
                "the item is in the private vault {:?}, whose items are never handed out; move it to a shared vault",
                details.name
            );
        }
        if personal {
            return confirm(&format!(
                "{:?} is in your own {} vault. Agents will be able to read it. Import it? [y/N] ",
                printable(&item.title),
                printable(&details.name)
            ));
        }
        self.vaults.insert(item.vault.id.clone(), true);
        Ok(true)
    }

    fn op(&self, args: &[&str]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let mut command = Command::new(self.op);
        command.args(self.account.map(|account| format!("--account={account}")));
        let output = command
            .args(args)
            .env(super::IMPORTING_VARIABLE, "1")
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .output()
            .with_context(|| format!("could not run {}", self.op.display()))?;
        ensure!(
            output.status.success(),
            "`op {} {}` failed; unlock 1Password (or run `op signin`) and try again",
            args[0],
            args[1]
        );
        Ok(Zeroizing::new(output.stdout))
    }
}

fn check_program(program: &Path) -> anyhow::Result<()> {
    let found = std::path::absolute(program)?;
    let real = std::fs::canonicalize(&found)
        .with_context(|| format!("could not find {}", found.display()))?;
    for path in found
        .ancestors()
        .skip(1)
        .chain(real.ancestors())
        .collect::<std::collections::BTreeSet<_>>()
    {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("could not inspect {}", path.display()))?;
        if changeable_by_others(
            meta.uid(),
            meta.gid(),
            meta.mode(),
            rustix::process::geteuid().as_raw(),
        ) {
            bail!(
                "refusing to run {}: another user can change {}, so it could hand your 1Password session to an agent; install op where only root or you can write (1Password's own installer does), or name such a copy with --op",
                found.display(),
                path.display()
            );
        }
    }
    Ok(())
}

fn changeable_by_others(uid: u32, gid: u32, mode: u32, me: u32) -> bool {
    let sticky = mode & 0o1000 != 0;
    let trusted_group =
        gid == ROOT_GROUP || (cfg!(target_os = "macos") && gid == MACOS_ADMIN_GROUP);
    let foreign = uid != 0 && uid != me;
    foreign || (!sticky && (mode & 0o002 != 0 || (mode & 0o020 != 0 && !trusted_group)))
}

fn spec_named(specs: Vec<OpItemSpec>, name: &str) -> anyhow::Result<OpItemSpec> {
    specs
        .into_iter()
        .find(|spec| spec.name == name)
        .with_context(|| format!("the config has no [[op_item]] named {name:?}"))
}

pub fn plan(names: &[String], config: Option<&Path>) -> anyhow::Result<()> {
    let specs = crate::load_config(config)?.config.op_items;
    let chosen = if names.is_empty() {
        specs
    } else {
        names
            .iter()
            .map(|name| spec_named(specs.clone(), name))
            .collect::<Result<_, _>>()?
    };
    let planned: Vec<Planned> = chosen
        .into_iter()
        .map(|spec| Planned {
            name: spec.name,
            item: spec.item,
        })
        .collect();
    writeln!(std::io::stdout(), "{}", serde_json::to_string(&planned)?)?;
    Ok(())
}

pub fn store(name: &str, config: Option<&Path>) -> anyhow::Result<()> {
    ensure!(
        !std::io::stdin().is_terminal(),
        "`credshim op import` runs this; run `credshim op import {name}` instead"
    );
    let config = crate::load_config(config)?.config;
    let audit = config.audit.path.clone();
    let store = config.secrets()?.open()?;
    let spec = spec_named(config.op_items, name)?;
    let mut json = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(MAX_ITEM_BYTES + 1)
        .read_to_end(&mut json)?;
    ensure!(
        json.len() as u64 <= MAX_ITEM_BYTES,
        "the item is larger than {MAX_ITEM_BYTES} bytes"
    );
    let mut item = StoredItem::from_stored(&json)?;
    ensure!(
        item.matches(&spec.reference()?),
        "1Password returned another item than {}",
        spec.item
    );
    item.keep(spec.fields.as_deref())?;
    ensure!(
        !item.fields.is_empty(),
        "the item has no field with a value"
    );
    store.set(&spec.secret_name(), item.to_secret()?)?;
    let kept = labels(&item.fields);
    record_change(audit.as_deref(), "op_import", name, Some(&kept))?;
    writeln!(std::io::stderr(), "{name}: stored {}", printable(&kept))?;
    Ok(())
}

pub fn remove(name: &str, config: Option<&Path>) -> anyhow::Result<()> {
    credshim_secrets::check_name(name)?;
    let config = crate::load_config(config)?.config;
    let removed = config.secrets()?.open()?.remove(&secret_name(name))?;
    ensure!(removed, "no values are stored for {name:?}");
    record_change(config.audit.path.as_deref(), "op_remove", name, None)?;
    writeln!(
        std::io::stderr(),
        "removed the stored values of {name}; remove its [[op_item]] from the config too if it is no longer needed"
    )?;
    Ok(())
}

fn record_change(
    audit: Option<&Path>,
    decision: &str,
    name: &str,
    fields: Option<&str>,
) -> anyhow::Result<()> {
    let Some(path) = audit else {
        return Ok(());
    };
    AuditLog::open(path)?.append(&serde_json::json!({
        "message": "op",
        "ingress": INGRESS,
        "decision": decision,
        "rules": name,
        "fields": fields,
        "by": "admin",
    }))
}

pub fn log(lines: usize, item: Option<&str>, config: Option<&Path>) -> anyhow::Result<()> {
    let config = crate::load_config(config)?.config;
    let path = config.audit.path.context("no [audit] path is configured")?;
    crate::tail::show_matching(&path, lines, |fields| {
        fields["ingress"] == INGRESS && item.is_none_or(|item| fields["rules"] == item)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_another_user_can_change_is_not_run() {
        const ME: u32 = 501;
        for (uid, gid, mode, changeable) in [
            (0, 0, 0o755, false),
            (ME, 20, 0o755, false),
            (502, 20, 0o755, true),
            (0, 0, 0o775, false),
            (0, 20, 0o775, true),
            (0, 0, 0o777, true),
            (0, 0, 0o1777, false),
        ] {
            assert_eq!(
                changeable_by_others(uid, gid, mode, ME),
                changeable,
                "{uid} {gid} {mode:o}"
            );
        }
    }
}
