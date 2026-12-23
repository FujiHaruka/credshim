use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime};

use anyhow::Context;
use credshim_core::{AUDIT_TARGET, Limiter, Switches};
use credshim_mitm::{Client, OpItems, OpReadRequest, ViewAnswer};
use credshim_secrets::SecretStore;

use super::item::{StoredItem, labels};
use super::{INGRESS, ItemRef, OpItemSpec, same};
use crate::handoff::{Handoff, shell_word};

const MAX_LOGGED_CHARS: usize = 300;

pub struct AuditLog {
    file: File,
    torn: AtomicBool,
}

impl AuditLog {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            file: crate::open_audit_log(path)?,
            torn: AtomicBool::new(false),
        })
    }

    pub fn append(&self, fields: &serde_json::Value) -> anyhow::Result<()> {
        let timestamp = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .context("could not format the time")?;
        let entry = serde_json::json!({
            "timestamp": timestamp,
            "level": "INFO",
            "fields": fields,
            "target": AUDIT_TARGET,
        });
        let start = if self.torn.load(Ordering::Acquire) {
            "\n"
        } else {
            ""
        };
        let written = (&self.file)
            .write_all(format!("{start}{entry}\n").as_bytes())
            .and_then(|()| self.file.sync_data());
        self.torn.store(written.is_err(), Ordering::Release);
        written.context("could not write the audit log")
    }
}

#[derive(Default)]
struct Served {
    specs: Vec<OpItemSpec>,
    store: Option<Arc<dyn SecretStore>>,
}

pub struct Broker {
    served: RwLock<Served>,
    switches: Arc<Switches>,
    limiter: Limiter,
    audit: Option<AuditLog>,
}

struct Refusal {
    decision: &'static str,
    reason: &'static str,
    rule: String,
    message: String,
}

impl Refusal {
    fn denied(reason: &'static str, rule: &str, message: String) -> Self {
        Self {
            decision: "deny",
            reason,
            rule: rule.to_string(),
            message,
        }
    }
}

struct Entry {
    spec: OpItemSpec,
    stored: anyhow::Result<Option<StoredItem>>,
}

impl Broker {
    pub fn new(switches: Arc<Switches>, audit: Option<AuditLog>) -> Self {
        Self {
            served: RwLock::default(),
            switches,
            limiter: Limiter::default(),
            audit,
        }
    }

    pub fn serve(&self, specs: Vec<OpItemSpec>, store: Option<Arc<dyn SecretStore>>) {
        *self
            .served
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Served { specs, store };
    }

    fn entries(&self) -> Vec<Entry> {
        let served = self
            .served
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        served
            .specs
            .iter()
            .map(|spec| Entry {
                spec: spec.clone(),
                stored: load(served.store.as_deref(), spec),
            })
            .collect()
    }

    fn find(&self, request: &OpReadRequest) -> Result<(OpItemSpec, StoredItem), Refusal> {
        let mut found: Vec<Entry> = self
            .entries()
            .into_iter()
            .filter(|entry| is_asked_for(entry, request))
            .collect();
        let shown = shown_request(request);
        if found.len() > 1 {
            return Err(Refusal::denied(
                "ambiguous",
                "",
                format!(
                    "several registered items match {shown}; name the vault with --vault or use the item's id"
                ),
            ));
        }
        let Some(Entry { spec, stored }) = found.pop() else {
            return Err(Refusal::denied(
                "not_registered",
                "",
                format!(
                    "{shown} is not registered with CredShim, and nothing else can read it for you; do not look for the value elsewhere. If the task only sends the value to an API, propose a [[rule]] and use its dummy. If it needs the value itself, propose an [[op_item]] with `credshim propose` and give the person the command it prints. `credshim op item list` shows what is registered"
                ),
            ));
        };
        let import = Handoff::current().as_person(&format!("op import {}", shell_word(&spec.name)));
        match stored {
            Ok(Some(item)) => Ok((spec, item)),
            Ok(None) => Err(Refusal::denied(
                "not_imported",
                &spec.name,
                format!(
                    "{shown} is registered, but its values are not imported from 1Password (or the config changed since); ask the person to run, in an admin session: {import}"
                ),
            )),
            Err(err) => Err(Refusal::denied(
                "store_error",
                &spec.name,
                format!(
                    "the stored values of {shown} cannot be used: {err:#}; the person can import them again: {import}"
                ),
            )),
        }
    }

    fn admit(&self, spec: &OpItemSpec) -> Result<(), Refusal> {
        if !self.switches.allows(&spec.switch()) {
            return Err(Refusal {
                decision: "off",
                reason: "off",
                rule: spec.name.clone(),
                message: format!(
                    "op_item {} is switched off; if the task needs it, ask the person to run: {}",
                    spec.name,
                    Handoff::current().as_service(
                        &format!("enable {} --for 30m", shell_word(&spec.name)),
                        None
                    )
                ),
            });
        }
        self.limiter
            .admit(
                [(spec.name.as_str(), spec.limits)],
                Instant::now(),
                SystemTime::now(),
            )
            .map(drop)
            .map_err(|over| Refusal {
                decision: "limited",
                reason: over.limit,
                rule: spec.name.clone(),
                message: format!(
                    "op_item {} is over its limit {}{}; do not retry in a loop",
                    spec.name,
                    over.limit,
                    over.retry_after
                        .map(|wait| format!(", try again in {}s", wait.as_secs().max(1)))
                        .unwrap_or_default()
                ),
            })
    }

    fn try_read(&self, client: Client, request: &OpReadRequest) -> Result<ViewAnswer, Refusal> {
        let (spec, mut item) = self.find(request)?;
        let info = item.info(&spec.name);
        let no_field =
            |err: anyhow::Error| Refusal::denied("no_such_field", &spec.name, format!("{err:#}"));
        item.keep(spec.fields.as_deref()).map_err(no_field)?;
        let mut fields = item.select(request.fields.as_deref()).map_err(no_field)?;
        if !request.reveal {
            for field in fields.iter_mut().filter(|field| field.concealed) {
                field.value = None;
            }
        }
        let released = labels(fields.iter().filter(|field| field.value.is_some()));
        if !released.is_empty() {
            self.admit(&spec)?;
            let mut entry = self.entry(client, request, "op_read", &spec.name);
            entry["item"] = format!("op://{}/{}", info.vault.name, info.title).into();
            entry["item_id"] = info.id.clone().into();
            entry["fields"] = released.into();
            self.record(&entry).map_err(|err| {
                Refusal::denied(
                    "not_recorded",
                    &spec.name,
                    format!("the read could not be recorded, so no value was handed out: {err:#}"),
                )
            })?;
        }
        Ok(ViewAnswer::OpItem { item: info, fields })
    }

    fn entry(
        &self,
        client: Client,
        request: &OpReadRequest,
        decision: &str,
        rule: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "message": "op",
            "ingress": INGRESS,
            "decision": decision,
            "rules": rule,
            "item": shortened(&shown_request(request)),
            "by": format!("uid {}", client.uid),
            "pid": client.pid,
            "claimed_cwd": request.origin.cwd.as_deref().map(shortened),
            "claimed_tty": request.origin.tty.as_deref().map(shortened),
        })
    }

    fn record(&self, entry: &serde_json::Value) -> anyhow::Result<()> {
        self.audit
            .as_ref()
            .context("the config has no [audit] path")?
            .append(entry)
    }
}

fn load(store: Option<&dyn SecretStore>, spec: &OpItemSpec) -> anyhow::Result<Option<StoredItem>> {
    let store = store.context("the secret store is not open")?;
    let Some(secret) = store.get(&spec.secret_name())? else {
        return Ok(None);
    };
    let item = StoredItem::from_secret(&secret)?;
    Ok(item.matches(&spec.reference()?).then_some(item))
}

fn is_asked_for(entry: &Entry, request: &OpReadRequest) -> bool {
    let matches = |vault: &str, item: &str| {
        same(item, &request.item)
            && request
                .vault
                .as_deref()
                .is_none_or(|wanted| same(vault, wanted))
    };
    let by_reference = entry
        .spec
        .reference()
        .is_ok_and(|reference| matches(&reference.vault, &reference.item));
    let by_stored = matches!(&entry.stored, Ok(Some(stored)) if stored.matches(&ItemRef {
        vault: request.vault.clone().unwrap_or_else(|| stored.vault.id.clone()),
        item: request.item.clone(),
    }));
    by_reference || by_stored
}

fn shown_request(request: &OpReadRequest) -> String {
    match &request.vault {
        Some(vault) => format!("op://{vault}/{}", request.item),
        None => format!("1Password item {:?}", request.item),
    }
}

fn shortened(text: &str) -> String {
    text.chars().take(MAX_LOGGED_CHARS).collect()
}

impl OpItems for Broker {
    fn list(&self) -> ViewAnswer {
        ViewAnswer::OpItems {
            items: self
                .entries()
                .into_iter()
                .filter_map(|entry| Some(entry.stored.ok()??.info(&entry.spec.name)))
                .collect(),
        }
    }

    fn read(&self, client: Client, request: OpReadRequest) -> ViewAnswer {
        self.try_read(client, &request).unwrap_or_else(|refusal| {
            let mut entry = self.entry(client, &request, refusal.decision, &refusal.rule);
            entry["reason"] = refusal.reason.into();
            if let Err(err) = self.record(&entry) {
                tracing::warn!(
                    error = format!("{err:#}"),
                    "could not record a refused read"
                );
            }
            ViewAnswer::Error {
                error: refusal.message,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_log_that_cannot_be_written_is_an_error() {
        let (socket, other) = UnixStream::pair().unwrap();
        drop(other);
        let log = AuditLog {
            file: File::from(std::os::fd::OwnedFd::from(socket)),
            torn: AtomicBool::new(false),
        };
        assert!(log.append(&serde_json::json!({"a": 1})).is_err());
        assert!(log.torn.load(Ordering::Acquire));
    }

    #[test]
    fn an_entry_after_a_torn_one_starts_on_its_own_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "{\"half").unwrap();
        let log = AuditLog::open(&path).unwrap();
        log.torn.store(true, Ordering::Release);
        log.append(&serde_json::json!({"a": 1})).unwrap();
        log.append(&serde_json::json!({"a": 2})).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
        for line in text.lines().skip(1) {
            serde_json::from_str::<serde_json::Value>(line).unwrap();
        }
    }
}
