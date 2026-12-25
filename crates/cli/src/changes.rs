use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, bail};
use credshim_core::{AUDIT_TARGET, BaseUrls};
use credshim_mitm::{AddRequest, ViewAnswer};
use credshim_secrets::StoreError;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::config::{self, Config};
use crate::draft;
use crate::handoff::{Handoff, shell_word};
use crate::preset;

pub const ADD_TOPIC: &str = "configuration#adding-a-preset-yourself";
pub const PROPOSE_TOPIC: &str = "configuration#proposing-a-change";
const MARKS_FILE: &str = "added.json";
const PROPOSALS_DIR: &str = "proposals";
pub const MAX_PROPOSAL_BYTES: usize = 32 << 10;
pub const MAX_PROPOSALS: usize = 20;
pub const MAX_NOTE_CHARS: usize = 500;
pub const PROPOSABLE: [&str; 8] = [
    "rule",
    "oauth",
    "ssh_key",
    "aws_key",
    "aws_sso_session",
    "aws_sso_role",
    "aws_assume_role",
    "op_item",
];

pub type ReloadReply = oneshot::Sender<Result<(), String>>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Mark {
    pub preset: String,
    pub at: u64,
    pub by: u32,
    pub imported: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Marks(BTreeMap<String, Mark>);

impl Marks {
    pub fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(MARKS_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn get(&self, name: &str) -> Option<&Mark> {
        self.0.get(name)
    }

    fn save(&self, dir: &Path) -> anyhow::Result<()> {
        write_replacing(&dir.join(MARKS_FILE), &serde_json::to_vec_pretty(self)?)
    }

    pub fn replaced(dir: &Path, secret: &str) -> anyhow::Result<()> {
        let mut marks = Self::load(dir);
        match marks.0.get_mut(secret) {
            Some(mark) if mark.imported => {
                mark.imported = false;
                marks.save(dir)
            }
            _ => Ok(()),
        }
    }
}

pub fn now() -> u64 {
    credshim_core::switch::unix_secs(SystemTime::now())
}

pub fn rfc3339(secs: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp(secs as i64)
        .ok()
        .and_then(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| secs.to_string())
}

pub fn write_through_links(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    if !path.is_symlink() {
        return write_replacing(path, contents);
    }
    let target = std::fs::canonicalize(path)
        .with_context(|| format!("could not resolve {}", path.display()))?;
    write_replacing(&target, contents)
}

pub fn write_replacing(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let context = || format!("could not write {}", path.display());
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let previous = std::fs::metadata(path).ok();
    let mut file = tempfile::NamedTempFile::new_in(dir).with_context(context)?;
    file.write_all(contents).with_context(context)?;
    let mode = previous.as_ref().map_or(0o600, |meta| meta.mode() & 0o777);
    std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(mode))
        .with_context(context)?;
    if let Some(meta) = &previous
        && rustix::process::geteuid().is_root()
    {
        std::os::unix::fs::chown(file.path(), Some(meta.uid()), Some(meta.gid()))
            .with_context(context)?;
    }
    file.as_file().sync_all().with_context(context)?;
    file.persist(path)
        .map_err(|err| err.error)
        .with_context(context)?;
    Ok(())
}

pub struct DirLock(#[allow(dead_code)] std::fs::File);

pub fn lock_dir(dir: &Path) -> anyhow::Result<DirLock> {
    let file = std::fs::File::open(dir)
        .with_context(|| format!("could not open {} to lock it", dir.display()))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .with_context(|| format!("could not lock {}", dir.display()))?;
    Ok(DirLock(file))
}

pub fn config_dir_of(config: &Path) -> PathBuf {
    config
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

pub struct Merged {
    pub text: String,
    pub replaces: Vec<String>,
}

pub fn merge(current: &str, proposal: &str) -> anyhow::Result<Merged> {
    let mut doc: toml_edit::DocumentMut =
        current.parse().context("the config is not valid TOML")?;
    let incoming: toml_edit::DocumentMut =
        proposal.parse().context("the proposal is not valid TOML")?;
    let mut next = max_position(doc.as_table()) + 1;
    let mut replaces = Vec::new();
    let mut seen = BTreeSet::new();
    if incoming.as_table().is_empty() {
        bail!("the proposal has no sections");
    }
    for (section, item) in incoming.iter() {
        if !PROPOSABLE.contains(&section) {
            bail!(
                "a proposal may hold only these sections: {}; [{section}] is for the admin to change in the config itself",
                PROPOSABLE.join(", ")
            );
        }
        let tables = item
            .as_array_of_tables()
            .with_context(|| format!("write each {section} as its own [[{section}]] table"))?;
        for table in tables.iter() {
            let name = table
                .get("name")
                .and_then(|value| value.as_str())
                .with_context(|| format!("a [[{section}]] in the proposal has no name"))?
                .to_string();
            if !seen.insert((section.to_string(), name.clone())) {
                bail!("the proposal has two [[{section}]] named {name:?}");
            }
            let mut table = table.clone();
            clear_positions(&mut table);
            let existing = doc
                .entry(section)
                .or_insert(toml_edit::Item::ArrayOfTables(
                    toml_edit::ArrayOfTables::new(),
                ))
                .as_array_of_tables_mut()
                .with_context(|| {
                    format!("the config writes {section} in a way a proposal cannot change; write it as [[{section}]] tables")
                })?;
            let index = existing
                .iter()
                .position(|old| old.get("name").and_then(|value| value.as_str()) == Some(&name));
            match index.and_then(|index| existing.get_mut(index)) {
                Some(old) => {
                    table.set_position(old.position());
                    table.decor_mut().clone_from(old.decor());
                    *old = table;
                    replaces.push(format!("{section} {name:?}"));
                }
                None => {
                    table.set_position(Some(next));
                    next += 1;
                    existing.push(table);
                }
            }
        }
    }
    Ok(Merged {
        text: doc.to_string(),
        replaces,
    })
}

fn max_position(table: &toml_edit::Table) -> isize {
    let mut max = table.position().unwrap_or(0);
    for (_, item) in table.iter() {
        match item {
            toml_edit::Item::Table(nested) => max = max.max(max_position(nested)),
            toml_edit::Item::ArrayOfTables(tables) => {
                for nested in tables.iter() {
                    max = max.max(max_position(nested));
                }
            }
            _ => {}
        }
    }
    max
}

fn clear_positions(table: &mut toml_edit::Table) {
    table.set_position(None);
    for (_, item) in table.iter_mut() {
        match item {
            toml_edit::Item::Table(nested) => clear_positions(nested),
            toml_edit::Item::ArrayOfTables(tables) => {
                for nested in tables.iter_mut() {
                    clear_positions(nested);
                }
            }
            _ => {}
        }
    }
}

pub fn valid_config(text: &str) -> anyhow::Result<Config> {
    let (config, _) = config::parse(text).map_err(|problem| problem.error)?;
    let problems = config.problems();
    if problems.is_empty() {
        return Ok(config);
    }
    let mut listing = format!(
        "with it the config would have {} problem{}",
        problems.len(),
        if problems.len() == 1 { "" } else { "s" }
    );
    for (number, problem) in problems.iter().enumerate() {
        let _ = write!(
            listing,
            "\n  {}. {:#}\n     docs: credshim docs {}",
            number + 1,
            problem.error,
            problem.topic
        );
    }
    bail!(listing)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    pub at: u64,
    pub by: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub fn proposals_dir(dir: &Path) -> PathBuf {
    dir.join(PROPOSALS_DIR)
}

impl Proposal {
    pub fn list(dir: &Path) -> anyhow::Result<Vec<Proposal>> {
        let dir = proposals_dir(dir);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(err).with_context(|| format!("could not read {}", dir.display()));
            }
        };
        let mut proposals: Vec<Proposal> = entries
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .filter_map(|entry| std::fs::read(entry.path()).ok())
            .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
            .collect();
        proposals.sort_by_key(|proposal| (proposal.at, proposal.id.clone()));
        Ok(proposals)
    }

    pub fn open(dir: &Path, id: &str) -> anyhow::Result<(Proposal, String)> {
        if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("{id:?} is not a proposal id; `credshim review` lists them");
        }
        let base = proposals_dir(dir).join(id);
        let meta = std::fs::read(base.with_extension("json")).with_context(|| {
            format!("there is no proposal {id}; `credshim review` lists the waiting ones")
        })?;
        let proposal: Proposal =
            serde_json::from_slice(&meta).with_context(|| format!("proposal {id} is damaged"))?;
        let text = config::read(&base.with_extension("toml"))?;
        Ok((proposal, text))
    }

    fn save(&self, dir: &Path, text: &str) -> anyhow::Result<()> {
        let proposals = proposals_dir(dir);
        std::fs::create_dir_all(&proposals)
            .with_context(|| format!("could not create {}", proposals.display()))?;
        std::fs::set_permissions(&proposals, std::fs::Permissions::from_mode(0o700))?;
        let base = proposals.join(&self.id);
        write_replacing(&base.with_extension("toml"), text.as_bytes())?;
        write_replacing(
            &base.with_extension("json"),
            &serde_json::to_vec_pretty(self)?,
        )
    }

    pub fn remove(dir: &Path, id: &str) -> anyhow::Result<()> {
        let base = proposals_dir(dir).join(id);
        for extension in ["json", "toml"] {
            match std::fs::remove_file(base.with_extension(extension)) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    return Err(err).with_context(|| format!("could not remove proposal {id}"));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn random_id() -> anyhow::Result<String> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|err| anyhow::anyhow!("no randomness: {err}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub fn names_in_use(config: &Config) -> BTreeSet<&str> {
    config
        .rules
        .iter()
        .flat_map(|rule| [rule.name.as_str(), rule.secret.as_str()])
        .chain(config.oauth.iter().map(|provider| provider.name.as_str()))
        .chain(
            config
                .oauth
                .iter()
                .filter_map(|provider| provider.client_secret_name()),
        )
        .chain(
            config
                .ssh_keys
                .iter()
                .flat_map(|key| [key.name.as_str(), key.secret.as_str()]),
        )
        .chain(config.aws_keys.iter().flat_map(|key| {
            [
                key.name.as_str(),
                key.access_key_id.as_str(),
                key.secret_access_key.as_str(),
            ]
        }))
        .chain(
            config
                .aws_sso_sessions
                .iter()
                .map(|session| session.name.as_str()),
        )
        .chain(config.aws_sso_roles.iter().map(|role| role.name.as_str()))
        .chain(
            config
                .aws_assume_roles
                .iter()
                .map(|role| role.name.as_str()),
        )
        .chain(config.op_items.iter().map(|item| item.name.as_str()))
        .chain([crate::VAULT_KEY_SECRET])
        .collect()
}

pub fn summary(proposal: &Config, replaces: &[String]) -> String {
    let mut out = draft::destinations(proposal, &Marks::default());
    if !replaces.is_empty() {
        let _ = writeln!(
            out,
            "It replaces what the config has now for: {}",
            replaces.join(", ")
        );
    }
    out
}

pub struct Daemon {
    config_path: PathBuf,
    dir: PathBuf,
    reload: mpsc::Sender<ReloadReply>,
}

impl Daemon {
    pub fn new(config_path: PathBuf, reload: mpsc::Sender<ReloadReply>) -> Self {
        let dir = config_dir_of(&config_path);
        Self {
            config_path,
            dir,
            reload,
        }
    }

    fn reload(&self) -> Result<(), String> {
        let (reply, answer) = oneshot::channel();
        self.reload
            .blocking_send(reply)
            .map_err(|_| "the proxy is shutting down".to_string())?;
        answer
            .blocking_recv()
            .map_err(|_| "the proxy is shutting down".to_string())?
    }

    fn try_add(&self, by: u32, request: AddRequest) -> anyhow::Result<ViewAnswer> {
        let _lock = lock_dir(&self.dir)?;
        let text = config::read(&self.config_path)?;
        let (config, _) =
            config::parse(&text).map_err(|problem| problem.into_error(&self.config_path))?;
        let preset = preset::http_preset(&request.preset).with_context(|| {
            format!(
                "{:?} is not a preset the developer user can add; these are: {}. Propose any other rule for the admin to review: credshim propose <file>",
                request.preset,
                preset::http_preset_names()
            )
        })?;
        if config.view.developer_adds == Some(false) {
            bail!(
                "the admin turned off adding rules from the developer user ([view] developer_adds = false); propose it instead: credshim preset {} > draft.toml && credshim propose draft.toml",
                preset.name
            );
        }
        let name = request.name.unwrap_or_else(|| preset.name.to_string());
        credshim_secrets::check_name(&name)?;
        if name.starts_with("credshim-") {
            bail!(
                "names that start with credshim- are kept for CredShim's own secrets; pick another with --name"
            );
        }
        if names_in_use(&config).contains(name.as_str()) {
            bail!("the config already uses the name {name:?}; pick another with --name");
        }
        let store = config.secrets()?.with_resolved_program()?.open()?;
        if store.get(&name)?.is_some() {
            bail!(
                "a secret named {name:?} is stored already, and the developer user cannot replace a secret; pick another name with --name, or ask the admin to replace it: {}",
                Handoff::current().as_service(&format!("secret set {}", shell_word(&name)), None)
            );
        }
        let env = (!config
            .rules
            .iter()
            .any(|rule| rule.env.as_deref() == Some(preset.env())))
        .then(|| preset.env());
        let prefix = if config
            .rules
            .iter()
            .any(|rule| rule.base_url_prefix.as_deref() == Some(preset.base_url_prefix()))
        {
            format!("/{name}")
        } else {
            preset.base_url_prefix().to_string()
        };
        let (rendered, dummy) = preset.render_as(&name, env, &prefix);
        let at = now();
        let mut candidate = text.clone();
        if !candidate.is_empty() && !candidate.ends_with('\n') {
            candidate.push('\n');
        }
        let _ = writeln!(
            candidate,
            "\n# added by uid {by} with `credshim add {}` at {}",
            preset.name,
            rfc3339(at)
        );
        if request.imported {
            candidate.push_str(
                "# its key came from a file the developer user could read: replace it with a new key\n",
            );
        }
        candidate.push_str(&rendered);
        valid_config(&candidate).context("the rule cannot be added")?;
        store.set(&name, request.value).map_err(|err| match err {
            StoreError::ReadOnly(_) => anyhow::anyhow!(
                "{err}, so the developer user cannot add a key to it; store the key in that tool, then propose the rule: credshim propose <file>"
            ),
            other => other.into(),
        })?;
        let undo_secret = || {
            if let Err(err) = store.remove(&name) {
                tracing::error!(secret = name.as_str(), error = %err, "could not remove the secret of a rule that was not added");
            }
        };
        if let Err(err) = write_through_links(&self.config_path, candidate.as_bytes()) {
            undo_secret();
            return Err(err);
        }
        let previous_marks = Marks::load(&self.dir);
        let mut marks = Marks::load(&self.dir);
        marks.0.insert(
            name.clone(),
            Mark {
                preset: preset.name.to_string(),
                at,
                by,
                imported: request.imported,
            },
        );
        if let Err(err) = marks.save(&self.dir) {
            tracing::warn!(
                error = format!("{err:#}"),
                "could not record who added the rule"
            );
        }
        if let Err(err) = self.reload() {
            if let Err(restore) = write_through_links(&self.config_path, text.as_bytes()) {
                tracing::error!(
                    error = format!("{restore:#}"),
                    "could not restore the config after a failed add"
                );
            }
            let _ = previous_marks.save(&self.dir);
            undo_secret();
            bail!("the proxy could not load the new rule, so nothing changed: {err}");
        }
        tracing::info!(
            target: AUDIT_TARGET,
            ingress = "config",
            rules = name.as_str(),
            decision = "add",
            preset = preset.name,
            imported = request.imported,
            by = format!("uid {by}"),
            "config"
        );
        let mut notes = Vec::new();
        if env.is_none() {
            notes.push(format!(
                "another rule sets {} already, so this rule sets no variable; give the dummy to the app yourself",
                preset.env()
            ));
        }
        if request.imported {
            notes.push(format!(
                "the key came from a file the developer user could read, so treat it as seen: create a new key at the provider and ask the admin to store it with {}",
                Handoff::current().as_service(&format!("secret set {}", shell_word(&name)), None)
            ));
        }
        notes.push(format!(
            "it is in use now; `credshim env --keys` prints the dummies, and {} is refreshed at the next service reload",
            "/etc/credshim/keys.env"
        ));
        Ok(ViewAnswer::Added {
            name,
            env: env.map(str::to_string),
            dummy,
            notes,
        })
    }

    fn try_propose(
        &self,
        by: u32,
        text: String,
        note: Option<String>,
    ) -> anyhow::Result<ViewAnswer> {
        if text.len() > MAX_PROPOSAL_BYTES {
            bail!("a proposal may be at most {MAX_PROPOSAL_BYTES} bytes");
        }
        if note
            .as_ref()
            .is_some_and(|note| note.chars().count() > MAX_NOTE_CHARS)
        {
            bail!("the note may be at most {MAX_NOTE_CHARS} characters");
        }
        let _lock = lock_dir(&self.dir)?;
        let waiting = Proposal::list(&self.dir)?;
        if waiting.len() >= MAX_PROPOSALS {
            bail!(
                "{MAX_PROPOSALS} proposals are waiting for the admin already; ask them to review or reject some: {}",
                Handoff::current().as_admin("review")
            );
        }
        let current = config::read(&self.config_path)?;
        let merged = merge(&current, &text)?;
        valid_config(&merged.text).context("the proposal cannot be applied")?;
        let (proposal_config, _) = config::parse(&text).map_err(|problem| problem.error)?;
        let proposal = Proposal {
            id: random_id()?,
            at: now(),
            by,
            note: note.filter(|note| !note.trim().is_empty()),
        };
        proposal.save(&self.dir, &text)?;
        tracing::info!(
            target: AUDIT_TARGET,
            ingress = "config",
            rules = section_names(&proposal_config).join(" ").as_str(),
            decision = "propose",
            proposal = proposal.id.as_str(),
            by = format!("uid {by}"),
            "config"
        );
        Ok(ViewAnswer::Proposed {
            summary: summary(&proposal_config, &merged.replaces),
            review: Handoff::current().as_admin(&format!("review {}", proposal.id)),
            id: proposal.id,
        })
    }

    fn try_keys(&self) -> anyhow::Result<ViewAnswer> {
        let text = config::read(&self.config_path)?;
        let (config, _) =
            config::parse(&text).map_err(|problem| problem.into_error(&self.config_path))?;
        let base_urls = BaseUrls::from_specs(&config.rules)?;
        Ok(ViewAnswer::Keys {
            keys: crate::env::render_keys(&config, &base_urls)?,
        })
    }

    fn try_proposals(&self) -> anyhow::Result<serde_json::Value> {
        let current = config::read(&self.config_path)?;
        let handoff = Handoff::current();
        let mut out = Vec::new();
        for proposal in Proposal::list(&self.dir)? {
            let Ok((_, text)) = Proposal::open(&self.dir, &proposal.id) else {
                continue;
            };
            let entries = config::parse(&text)
                .map(|(config, _)| draft::policy_entries(&config, &Marks::default()))
                .unwrap_or_default();
            let replaces = merge(&current, &text)
                .map(|merged| merged.replaces)
                .unwrap_or_default();
            out.push(serde_json::json!({
                "id": proposal.id,
                "at": proposal.at,
                "by": proposal.by,
                "note": proposal.note,
                "entries": entries,
                "replaces": replaces,
                "review": handoff.as_admin(&format!("review {}", proposal.id)),
            }));
        }
        Ok(serde_json::Value::Array(out))
    }
}

pub fn section_names(config: &Config) -> Vec<String> {
    draft::policy_entries(config, &Marks::default())
        .into_iter()
        .map(|entry| entry.name)
        .collect()
}

fn refused(err: &anyhow::Error) -> ViewAnswer {
    ViewAnswer::Error {
        error: format!("{err:#}"),
    }
}

impl credshim_mitm::Changes for Daemon {
    fn add(&self, by: u32, request: AddRequest) -> ViewAnswer {
        self.try_add(by, request)
            .unwrap_or_else(|err| refused(&err))
    }

    fn propose(&self, by: u32, text: String, note: Option<String>) -> ViewAnswer {
        self.try_propose(by, text, note)
            .unwrap_or_else(|err| refused(&err))
    }

    fn keys(&self) -> ViewAnswer {
        self.try_keys().unwrap_or_else(|err| refused(&err))
    }

    fn proposals(&self) -> serde_json::Value {
        self.try_proposals().unwrap_or_else(|err| {
            tracing::warn!(error = format!("{err:#}"), "could not list the proposals");
            serde_json::Value::Array(Vec::new())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(text: &str, section: &str) -> Vec<String> {
        let table: toml::Table = toml::from_str(text).unwrap();
        table[section]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn a_new_entry_goes_to_the_end_and_a_replaced_one_keeps_its_place_and_comment() {
        let current = "# top\n[[rule]]\nname = \"a\"\nx = 1\n\n[rule.limits]\nper_minute = 1\n\n# keep me\n[[rule]]\nname = \"c\"\n\n[ssh]\nsocket = \"s\"\n";
        let proposal = "[[rule]]\nname = \"b\"\n\n[[rule]]\nname = \"a\"\ny = 2\n\n[rule.limits]\nper_day = 3\n";

        let merged = merge(current, proposal).unwrap();

        assert_eq!(merged.replaces, vec!["rule \"a\"".to_string()]);
        assert_eq!(names(&merged.text, "rule"), ["a", "c", "b"]);
        let table: toml::Table = toml::from_str(&merged.text).unwrap();
        let a = &table["rule"][0];
        assert_eq!(a["y"].as_integer(), Some(2));
        assert!(a.get("x").is_none());
        assert_eq!(a["limits"]["per_day"].as_integer(), Some(3));
        assert!(a["limits"].get("per_minute").is_none());
        assert_eq!(table["ssh"]["socket"].as_str(), Some("s"));
        assert!(merged.text.starts_with("# top\n"), "{}", merged.text);
        assert!(
            merged.text.contains("# keep me\n[[rule]]\nname = \"c\""),
            "{}",
            merged.text
        );
        assert!(
            merged.text.find("[ssh]").unwrap() < merged.text.find("name = \"b\"").unwrap(),
            "{}",
            merged.text
        );
    }

    #[test]
    fn a_first_section_of_a_kind_is_added_after_everything_else() {
        let current = "[listen]\naddr = \"127.0.0.1:8787\"\n";
        let merged = merge(current, "[[aws_key]]\nname = \"k\"\n").unwrap();
        assert!(merged.replaces.is_empty());
        assert_eq!(names(&merged.text, "aws_key"), ["k"]);
        assert!(merged.text.starts_with("[listen]\n"), "{}", merged.text);
    }

    #[test]
    fn a_proposal_cannot_hold_other_sections_or_unnamed_entries() {
        for (proposal, expected) in [
            (
                "[secrets]\nbackend = \"keychain\"\n",
                "[secrets] is for the admin",
            ),
            ("listen = 1\n", "[listen] is for the admin"),
            ("rule = 1\n", "write each rule as its own [[rule]] table"),
            ("[[oauth]]\nclient_id = \"x\"\n", "has no name"),
            ("", "no sections"),
        ] {
            let err = merge("", proposal).err().unwrap();
            assert!(format!("{err:#}").contains(expected), "{err:#}");
        }
    }
}
