use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use credshim_verified::decide;
use credshim_verified::limit::{Caps, Over, Window};
use http::{HeaderMap, Method, Uri};
use serde::Deserialize;

use crate::rule;

const METHOD_OVERRIDES: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];
const METHOD_OVERRIDE_PARAM: &str = "_method";
const PATH_OVERRIDES: [&str; 2] = ["x-original-url", "x-rewrite-url"];

const DAY_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub per_minute: Option<u32>,
    pub per_day: Option<u32>,
    pub concurrent: Option<u32>,
}

impl Limits {
    fn is_unlimited(&self) -> bool {
        self.per_minute.is_none() && self.per_day.is_none() && self.concurrent.is_none()
    }

    fn caps(&self) -> Caps {
        Caps {
            per_minute: self.per_minute,
            per_day: self.per_day,
            concurrent: self.concurrent,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    methods: Option<Vec<Method>>,
    paths: Option<Vec<String>>,
    limits: Limits,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("allow_methods must list at least one method")]
    NoMethods,
    #[error("allow_methods entry {0:?} is not an HTTP method")]
    InvalidMethod(String),
    #[error("allow_paths must list at least one path")]
    NoPaths,
    #[error(
        "allow_paths entry {0:?} must start with '/', use only printable ASCII without spaces, and contain no dot segments, '%', '?', '#' or '\\'"
    )]
    InvalidPath(String),
    #[error("limits must be positive")]
    ZeroLimit,
}

impl Policy {
    pub fn new(
        methods: Option<Vec<String>>,
        paths: Option<Vec<String>>,
        limits: Limits,
    ) -> Result<Self, PolicyError> {
        let methods = methods
            .map(|methods| {
                if methods.is_empty() {
                    return Err(PolicyError::NoMethods);
                }
                methods
                    .into_iter()
                    .map(|method| {
                        let upper = method.to_ascii_uppercase();
                        Method::from_bytes(upper.as_bytes())
                            .map_err(|_| PolicyError::InvalidMethod(method))
                    })
                    .collect()
            })
            .transpose()?;
        if let Some(paths) = &paths {
            if paths.is_empty() {
                return Err(PolicyError::NoPaths);
            }
            if let Some(bad) = paths.iter().find(|path| !rule::is_clean_path_prefix(path)) {
                return Err(PolicyError::InvalidPath(bad.clone()));
            }
        }
        if [limits.per_minute, limits.per_day, limits.concurrent].contains(&Some(0)) {
            return Err(PolicyError::ZeroLimit);
        }
        Ok(Self {
            methods,
            paths,
            limits,
        })
    }

    pub fn allows(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
        let path_ok = self.paths().is_none_or(|paths| {
            decide::path_is_allowed(&paths, uri.path().as_bytes()) && !overrides_path(headers)
        });
        self.allows_method(method, uri, headers) && path_ok
    }

    pub(crate) fn allows_method(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
        self.methods.as_ref().is_none_or(|methods| {
            requested_methods(method, uri, headers)
                .all(|requested| requested.is_some_and(|requested| methods.contains(&requested)))
        })
    }

    pub(crate) fn paths(&self) -> Option<Vec<&[u8]>> {
        self.paths
            .as_ref()
            .map(|paths| paths.iter().map(String::as_bytes).collect())
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }
}

pub(crate) fn overrides_path(headers: &HeaderMap) -> bool {
    PATH_OVERRIDES
        .iter()
        .any(|name| headers.contains_key(*name))
}

pub(crate) fn overrides_method(uri: &Uri, headers: &HeaderMap) -> bool {
    requested_methods(&Method::GET, uri, headers).count() > 1
}

pub(crate) fn is_method_override_param(name: &[u8]) -> bool {
    name == METHOD_OVERRIDE_PARAM.as_bytes()
}

fn requested_methods<'a>(
    method: &Method,
    uri: &'a Uri,
    headers: &'a HeaderMap,
) -> impl Iterator<Item = Option<Method>> + 'a {
    let overridden = METHOD_OVERRIDES
        .iter()
        .flat_map(move |name| headers.get_all(*name))
        .map(|value| value.to_str().ok().and_then(parse_method));
    let in_query = form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .filter(|(name, _)| name == METHOD_OVERRIDE_PARAM)
        .map(|(_, value)| parse_method(&value));
    std::iter::once(Some(method.clone()))
        .chain(overridden)
        .chain(in_query)
}

fn parse_method(value: &str) -> Option<Method> {
    Method::from_bytes(value.trim().to_ascii_uppercase().as_bytes()).ok()
}

struct Usage {
    window: Window,
    active: Arc<AtomicU32>,
}

impl Default for Usage {
    fn default() -> Self {
        Self {
            window: Window::new(),
            active: Arc::default(),
        }
    }
}

pub struct Limiter {
    started: Instant,
    usages: Mutex<HashMap<String, Usage>>,
}

impl Default for Limiter {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            usages: Mutex::default(),
        }
    }
}

impl fmt::Debug for Limiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Limiter").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverLimit {
    pub rule: String,
    pub limit: &'static str,
    pub retry_after: Option<Duration>,
}

#[derive(Debug, Default)]
pub struct Permit {
    held: Vec<Arc<AtomicU32>>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        for active in &self.held {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Limiter {
    pub fn admit<'a>(
        &self,
        rules: impl IntoIterator<Item = (&'a str, Limits)>,
        now: Instant,
        wall: SystemTime,
    ) -> Result<Permit, OverLimit> {
        let mut seen = HashSet::new();
        let rules: Vec<(&str, Limits)> = rules
            .into_iter()
            .filter(|(name, limits)| !limits.is_unlimited() && seen.insert(*name))
            .collect();
        let since_epoch = wall
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let now = u64::try_from(now.saturating_duration_since(self.started).as_nanos())
            .unwrap_or(u64::MAX);
        let mut usages = self
            .usages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (name, limits) in &rules {
            let usage = usages.entry((*name).to_string()).or_default();
            let active = usage.active.load(Ordering::Acquire);
            let over = usage
                .window
                .check(limits.caps(), now, since_epoch / DAY_SECS, active);
            let (limit, retry_after) = match over {
                None => continue,
                Some(Over::PerDay) => (
                    "per_day",
                    Some(Duration::from_secs(DAY_SECS - since_epoch % DAY_SECS)),
                ),
                Some(Over::PerMinute { wait_nanos }) => {
                    ("per_minute", Some(Duration::from_nanos(wait_nanos)))
                }
                Some(Over::Concurrent) => ("concurrent", None),
            };
            return Err(OverLimit {
                rule: (*name).to_string(),
                limit,
                retry_after,
            });
        }
        let mut permit = Permit::default();
        for (name, limits) in &rules {
            let usage = usages.get_mut(*name).expect("checked above");
            usage.window.record(limits.caps());
            usage.active.fetch_add(1, Ordering::AcqRel);
            permit.held.push(usage.active.clone());
        }
        Ok(permit)
    }
}
