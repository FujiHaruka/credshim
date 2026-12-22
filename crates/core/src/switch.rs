use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use credshim_verified::switch::{self, Lowered};
use serde::{Deserialize, Serialize};

use crate::rule::Switch;

pub const MAX_ON: Duration = Duration::from_secs(24 * 60 * 60);
pub const MAX_OFF: Duration = Duration::from_secs(30 * 24 * 60 * 60);
pub const MAX_REASON_CHARS: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    On,
    Off,
}

impl State {
    pub fn by_default(off_by_default: bool) -> Self {
        if off_by_default {
            State::Off
        } else {
            State::On
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            State::On => "on",
            State::Off => "off",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Override {
    pub state: State,
    pub until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Override {
    fn facts(&self) -> switch::Override {
        switch::Override {
            on: self.state == State::On,
            until: self.until,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub name: String,
    pub default: State,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SwitchError {
    #[error("no rule has the switch {0:?}")]
    Unknown(String),
    #[error("switch {name:?} is {default} by default, so turning it {state} needs --for")]
    NeedsDuration {
        name: String,
        default: &'static str,
        state: &'static str,
    },
    #[error("--for must be between 1 second and {max}")]
    BadDuration { max: String },
}

#[derive(Debug, Default)]
struct Inner {
    defaults: BTreeMap<String, State>,
    overrides: BTreeMap<String, Override>,
}

#[derive(Debug, Default)]
pub struct Switches {
    inner: Mutex<Inner>,
}

impl Switches {
    pub fn new(overrides: BTreeMap<String, Override>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                defaults: BTreeMap::new(),
                overrides,
            }),
        }
    }

    pub fn declare(&self, defaults: BTreeMap<String, State>) {
        self.lock().defaults = defaults;
    }

    pub fn is_on(&self, name: &str, off_by_default: bool, now: SystemTime) -> bool {
        let inner = self.lock();
        let default = inner
            .defaults
            .get(name)
            .copied()
            .unwrap_or(State::by_default(off_by_default));
        let current = inner.overrides.get(name).map(Override::facts);
        switch::is_on(default == State::On, current, unix_secs(now))
    }

    pub fn allows(&self, switch: &Switch) -> bool {
        self.is_on(&switch.name, switch.off_by_default, SystemTime::now())
    }

    pub fn set(
        &self,
        name: &str,
        state: State,
        duration: Option<Duration>,
        reason: Option<&str>,
        now: SystemTime,
    ) -> Result<Status, SwitchError> {
        let mut inner = self.lock();
        let default = inner.default_of(name)?;
        if state == default {
            inner.overrides.remove(name);
            return Ok(inner.status(name, default, now));
        }
        let until = deadline(name, default, state, duration, now)?;
        inner.overrides.insert(
            name.to_string(),
            Override {
                state,
                until,
                reason: reason.map(clean_reason),
            },
        );
        Ok(inner.status(name, default, now))
    }

    pub fn lower(
        &self,
        name: &str,
        duration: Option<Duration>,
        reason: Option<&str>,
        now: SystemTime,
    ) -> Result<Status, SwitchError> {
        let mut inner = self.lock();
        let default = inner.default_of(name)?;
        let until = match default {
            State::On => deadline(name, default, State::Off, duration, now)?,
            State::Off => 0,
        };
        let current = inner.overrides.get(name).map(Override::facts);
        match switch::lower(default == State::On, current, until) {
            Lowered::Keep => {}
            Lowered::Clear => {
                inner.overrides.remove(name);
            }
            Lowered::Off { until } => {
                inner.overrides.insert(
                    name.to_string(),
                    Override {
                        state: State::Off,
                        until,
                        reason: reason.map(clean_reason),
                    },
                );
            }
        }
        Ok(inner.status(name, default, now))
    }

    pub fn list(&self, now: SystemTime) -> Vec<Status> {
        let inner = self.lock();
        inner
            .defaults
            .iter()
            .map(|(name, default)| inner.status(name, *default, now))
            .collect()
    }

    pub fn overrides(&self, now: SystemTime) -> BTreeMap<String, Override> {
        let mut inner = self.lock();
        let secs = unix_secs(now);
        inner.overrides.retain(|_, o| o.until > secs);
        inner.overrides.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Inner {
    fn default_of(&self, name: &str) -> Result<State, SwitchError> {
        self.defaults
            .get(name)
            .copied()
            .ok_or_else(|| SwitchError::Unknown(name.to_string()))
    }

    fn status(&self, name: &str, default: State, now: SystemTime) -> Status {
        match active(self.overrides.get(name), now).filter(|o| o.state != default) {
            Some(o) => Status {
                name: name.to_string(),
                default,
                state: o.state,
                until: Some(o.until),
                reason: o.reason.clone(),
            },
            None => Status {
                name: name.to_string(),
                default,
                state: default,
                until: None,
                reason: None,
            },
        }
    }
}

fn active(o: Option<&Override>, now: SystemTime) -> Option<&Override> {
    o.filter(|o| o.until > unix_secs(now))
}

fn deadline(
    name: &str,
    default: State,
    state: State,
    duration: Option<Duration>,
    now: SystemTime,
) -> Result<u64, SwitchError> {
    let max = match state {
        State::On => MAX_ON,
        State::Off => MAX_OFF,
    };
    let duration = duration.ok_or_else(|| SwitchError::NeedsDuration {
        name: name.to_string(),
        default: default.name(),
        state: state.name(),
    })?;
    switch::deadline(unix_secs(now), duration.as_secs(), max.as_secs())
        .filter(|_| duration <= max)
        .ok_or_else(|| SwitchError::BadDuration {
            max: format_duration(max),
        })
}

pub fn unix_secs(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub fn clean_reason(reason: &str) -> String {
    reason
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_REASON_CHARS)
        .collect()
}

pub fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.trim();
    let split = text.find(|c: char| !c.is_ascii_digit())?;
    let (number, unit) = text.split_at(split);
    let number: u64 = number.parse().ok()?;
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => return None,
    };
    number.checked_mul(unit).map(Duration::from_secs)
}

pub fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    match secs {
        s if s >= 24 * 60 * 60 && s % (24 * 60 * 60) == 0 => format!("{}d", s / (24 * 60 * 60)),
        s if s >= 60 * 60 && s % (60 * 60) == 0 => format!("{}h", s / (60 * 60)),
        s if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}
