use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use credshim_core::AUDIT_TARGET;
use credshim_core::switch::{Override, State, Status, SwitchError, Switches};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Admin,
    Anyone,
}

impl Caller {
    fn name(self) -> &'static str {
        match self {
            Caller::Admin => "admin",
            Caller::Anyone => "anyone",
        }
    }
}

#[derive(Debug, Default)]
pub struct Switchboard {
    switches: Arc<Switches>,
    path: Option<PathBuf>,
    saving: Mutex<()>,
}

impl Switchboard {
    pub fn open(path: Option<PathBuf>) -> Self {
        let overrides = path.as_deref().map(load).unwrap_or_default();
        Self {
            switches: Arc::new(Switches::new(overrides)),
            path,
            saving: Mutex::default(),
        }
    }

    pub fn switches(&self) -> Arc<Switches> {
        self.switches.clone()
    }

    pub fn declare(&self, defaults: BTreeMap<String, State>) {
        self.switches.declare(defaults);
    }

    pub fn list(&self) -> Vec<Status> {
        self.switches.list(SystemTime::now())
    }

    pub fn set(
        &self,
        name: &str,
        state: State,
        duration: Option<Duration>,
        reason: Option<&str>,
    ) -> Result<Status, SwitchError> {
        let status = self
            .switches
            .set(name, state, duration, reason, SystemTime::now());
        self.settle(Caller::Admin, status)
    }

    pub fn lower(
        &self,
        name: &str,
        duration: Option<Duration>,
        reason: Option<&str>,
    ) -> Result<Status, SwitchError> {
        let status = self
            .switches
            .lower(name, duration, reason, SystemTime::now());
        self.settle(Caller::Anyone, status)
    }

    fn settle(
        &self,
        caller: Caller,
        status: Result<Status, SwitchError>,
    ) -> Result<Status, SwitchError> {
        let status = status?;
        self.save();
        tracing::info!(
            target: AUDIT_TARGET,
            ingress = "switch",
            rules = status.name.as_str(),
            decision = "switch",
            state = status.state.name(),
            default = status.default.name(),
            until = status.until,
            by = caller.name(),
            reason = status.reason.as_deref().unwrap_or(""),
            "switch"
        );
        Ok(status)
    }

    fn save(&self) {
        let Some(path) = &self.path else {
            return;
        };
        let _held = self
            .saving
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let overrides = self.switches.overrides(SystemTime::now());
        if let Err(err) = write_atomically(path, &overrides) {
            tracing::error!(path = %path.display(), error = %err, "could not save the switches; they last until the proxy restarts");
        }
    }
}

fn load(path: &Path) -> BTreeMap<String, Override> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return BTreeMap::new(),
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "could not read the saved switches; every rule starts in its default state");
            return BTreeMap::new();
        }
    };
    serde_json::from_str(&text).unwrap_or_else(|err| {
        tracing::warn!(path = %path.display(), error = %err, "the saved switches are not valid; every rule starts in its default state");
        BTreeMap::new()
    })
}

fn write_atomically(path: &Path, overrides: &BTreeMap<String, Override>) -> std::io::Result<()> {
    let text = serde_json::to_string(overrides).map_err(std::io::Error::other)?;
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let partial = path.with_extension("json.partial");
    let _ = std::fs::remove_file(&partial);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&partial, path)
}
