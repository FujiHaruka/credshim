use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;

use http::{Method, Response, StatusCode};

pub use credshim_core::AUDIT_TARGET;

use crate::guide::{Refusal, RequestId};
use crate::live::Live;
use crate::proxy::ProxyBody;

#[derive(Debug)]
pub(crate) enum Outcome {
    Pass,
    Injected(Vec<String>),
    Exchanged(String),
    Denied(String),
    Blocked,
    Resigned(String),
    Assumed(String),
    Issued(String),
    NotAllowed(String),
    Off(String),
    Limited(String),
    Misdirected,
    Failed(String),
    Tunnel,
    Rejected,
}

impl Outcome {
    fn decision(&self) -> &'static str {
        match self {
            Outcome::Pass => "pass",
            Outcome::Injected(_) => "inject",
            Outcome::Exchanged(_) => "oauth",
            Outcome::Denied(_) | Outcome::Blocked => "deny",
            Outcome::Resigned(_) => "resign",
            Outcome::Assumed(_) => "assume_role",
            Outcome::Issued(_) => "eks_token",
            Outcome::NotAllowed(_) => "not_allowed",
            Outcome::Off(_) => "off",
            Outcome::Limited(_) => "limited",
            Outcome::Misdirected => "misdirected",
            Outcome::Failed(_) => "error",
            Outcome::Tunnel => "tunnel",
            Outcome::Rejected => "rejected",
        }
    }

    fn rules(&self) -> String {
        match self {
            Outcome::Injected(rules) => rules.join(","),
            Outcome::Exchanged(rule)
            | Outcome::Denied(rule)
            | Outcome::Resigned(rule)
            | Outcome::Assumed(rule)
            | Outcome::Issued(rule)
            | Outcome::NotAllowed(rule)
            | Outcome::Off(rule)
            | Outcome::Limited(rule)
            | Outcome::Failed(rule) => rule.clone(),
            Outcome::Pass
            | Outcome::Blocked
            | Outcome::Misdirected
            | Outcome::Tunnel
            | Outcome::Rejected => String::new(),
        }
    }
}

pub(crate) struct Entry<'a> {
    pub ingress: &'static str,
    pub scheme: &'static str,
    pub host: &'a str,
    pub port: u16,
    pub method: &'a Method,
    pub path: &'a str,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct AwsLabels {
    pub service: String,
    pub region: String,
    pub operation: String,
    pub cluster: String,
    pub reason: &'static str,
}

impl AwsLabels {
    pub(crate) fn new(labels: &credshim_aws::Labels, reason: Option<credshim_aws::Reason>) -> Self {
        let scope = labels.scope.as_ref();
        Self {
            service: scope.map(|s| s.service.clone()).unwrap_or_default(),
            region: scope.map(|s| s.region.clone()).unwrap_or_default(),
            operation: labels.operation.clone().unwrap_or_default(),
            cluster: String::new(),
            reason: reason.map_or("", credshim_aws::Reason::name),
        }
    }

    pub(crate) fn reason(reason: credshim_aws::Reason) -> Self {
        Self {
            reason: reason.name(),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Counts {
    pub injected: u64,
    pub exchanged: u64,
    pub denied: u64,
    pub not_allowed: u64,
    pub off: u64,
    pub limited: u64,
    pub failed: u64,
}

pub fn rule_names(
    injector: &credshim_core::Injector,
    aws: Option<&credshim_aws::Aws>,
) -> Vec<String> {
    injector
        .rules()
        .rules()
        .iter()
        .map(|rule| rule.name().to_string())
        .chain(
            aws.iter()
                .flat_map(|aws| aws.rules())
                .map(|rule| rule.name().to_string()),
        )
        .collect()
}

#[derive(Debug, Default)]
pub struct Stats {
    rules: Mutex<BTreeMap<String, Counts>>,
}

impl Stats {
    pub fn new<I, S>(rules: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            rules: Mutex::new(
                rules
                    .into_iter()
                    .map(|name| (name.into(), Counts::default()))
                    .collect(),
            ),
        }
    }

    pub fn set_rules<I, S>(&self, rules: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut counts = self.lock();
        let previous = std::mem::take(&mut *counts);
        *counts = rules
            .into_iter()
            .map(|name| {
                let name = name.into();
                let kept = previous.get(&name).copied().unwrap_or_default();
                (name, kept)
            })
            .collect();
    }

    pub fn snapshot(&self) -> BTreeMap<String, Counts> {
        self.lock().clone()
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"rules\":{");
        for (i, (name, c)) in self.lock().iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "\"{}\":{{\"injected\":{},\"exchanged\":{},\"denied\":{},\"not_allowed\":{},\"off\":{},\"limited\":{},\"failed\":{}}}",
                name.escape_default(),
                c.injected,
                c.exchanged,
                c.denied,
                c.not_allowed,
                c.off,
                c.limited,
                c.failed
            );
        }
        out.push_str("}}\n");
        out
    }

    fn record(&self, outcome: &Outcome) {
        let mut rules = self.lock();
        let mut bump = |name: &str, field: fn(&mut Counts) -> &mut u64| {
            *field(rules.entry(name.to_string()).or_default()) += 1;
        };
        match outcome {
            Outcome::Injected(names) => {
                for name in names {
                    bump(name, |c| &mut c.injected);
                }
            }
            Outcome::Resigned(name) | Outcome::Assumed(name) | Outcome::Issued(name) => {
                bump(name, |c| &mut c.injected)
            }
            Outcome::Exchanged(name) => bump(name, |c| &mut c.exchanged),
            Outcome::Denied(name) => bump(name, |c| &mut c.denied),
            Outcome::NotAllowed(name) => bump(name, |c| &mut c.not_allowed),
            Outcome::Off(name) => bump(name, |c| &mut c.off),
            Outcome::Limited(name) => bump(name, |c| &mut c.limited),
            Outcome::Failed(name) => bump(name, |c| &mut c.failed),
            Outcome::Pass
            | Outcome::Blocked
            | Outcome::Misdirected
            | Outcome::Tunnel
            | Outcome::Rejected => {}
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Counts>> {
        self.rules
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub(crate) fn record(
    entry: &Entry<'_>,
    aws: Option<&AwsLabels>,
    outcome: &Outcome,
    response: Response<ProxyBody>,
    live: &Live,
) -> Response<ProxyBody> {
    let id = RequestId::new();
    let detail = response.extensions().get::<Refusal>().map(Refusal::why);
    write(
        entry,
        aws,
        outcome,
        response.status(),
        &id,
        detail,
        live.stats(),
    );
    live.guide().finish(Some(&id), response)
}

pub(crate) fn record_unanswered(
    entry: &Entry<'_>,
    outcome: &Outcome,
    status: StatusCode,
    detail: Option<&str>,
    stats: &Stats,
) {
    write(
        entry,
        None,
        outcome,
        status,
        &RequestId::new(),
        detail,
        stats,
    );
}

pub(crate) fn connect_entry<'a>(scheme: &'static str, host: &'a str, port: u16) -> Entry<'a> {
    Entry {
        ingress: "connect",
        scheme,
        host,
        port,
        method: &CONNECT,
        path: "",
    }
}

static CONNECT: Method = Method::CONNECT;

fn write(
    entry: &Entry<'_>,
    aws: Option<&AwsLabels>,
    outcome: &Outcome,
    status: StatusCode,
    id: &RequestId,
    detail: Option<&str>,
    stats: &Stats,
) {
    stats.record(outcome);
    if let Some(aws) = aws {
        tracing::info!(
            target: AUDIT_TARGET,
            id = id.as_str(),
            detail,
            ingress = entry.ingress,
            scheme = entry.scheme,
            host = entry.host,
            port = entry.port,
            method = %entry.method,
            path = entry.path,
            rules = %outcome.rules(),
            decision = outcome.decision(),
            status = status.as_u16(),
            service = %aws.service,
            region = %aws.region,
            operation = %aws.operation,
            cluster = %aws.cluster,
            reason = aws.reason,
            "request"
        );
        return;
    }
    tracing::info!(
        target: AUDIT_TARGET,
        id = id.as_str(),
        detail,
        ingress = entry.ingress,
        scheme = entry.scheme,
        host = entry.host,
        port = entry.port,
        method = %entry.method,
        path = entry.path,
        rules = %outcome.rules(),
        decision = outcome.decision(),
        status = status.as_u16(),
        "request"
    );
}
