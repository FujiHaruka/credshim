use credshim_verified::decide;
use http::request::Parts;

use crate::policy;
use crate::rule::{self, Attach, Location, Rule, RuleError, RuleSpec};
use crate::scan;

#[derive(Clone, Copy, Debug)]
pub struct Destination<'a> {
    pub host: &'a str,
    pub port: u16,
}

#[derive(Clone, Debug, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

#[derive(Debug)]
pub enum Decision<'r> {
    Pass,
    Inject(Vec<Edit<'r>>),
    Deny(&'r Rule),
    Off(&'r Rule),
    NotAllowed(&'r Rule),
}

#[derive(Clone, Copy, Debug)]
pub struct Edit<'r> {
    rule: &'r Rule,
    action: Action<'r>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action<'r> {
    Replace(&'r Location),
    Attach(&'r Attach),
}

impl<'r> Edit<'r> {
    pub fn rule(&self) -> &'r Rule {
        self.rule
    }

    pub fn action(&self) -> Action<'r> {
        self.action
    }
}

impl RuleSet {
    pub fn new(specs: Vec<RuleSpec>) -> Result<Self, RuleError> {
        Self::from_rules(
            specs
                .into_iter()
                .map(Rule::from_spec)
                .collect::<Result<_, _>>()?,
        )
    }

    pub fn from_rules(rules: Vec<Rule>) -> Result<Self, RuleError> {
        Ok(Self {
            rules: rule::validate(rules)?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().flat_map(Rule::hosts)
    }

    pub fn decide(&self, dest: Destination<'_>, parts: &Parts) -> Decision<'_> {
        decide(&self.rules, dest, parts, |_| true, true)
    }

    pub fn first_dummy_in(&self, parts: &Parts) -> Option<&Rule> {
        first_dummy_in(&self.rules, parts)
    }
}

fn sent_by_another_site(dest: Destination<'_>, parts: &Parts) -> bool {
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().to_ascii_lowercase())
    };
    match header("sec-fetch-site").as_deref() {
        Some("same-origin" | "same-site" | "none") => false,
        Some("cross-site") => {
            !is_top_level_navigation(parts, header("sec-fetch-mode"), header("sec-fetch-dest"))
        }
        Some(_) => true,
        None => header("origin").is_some_and(|origin| origin != own_origin(dest)),
    }
}

fn is_top_level_navigation(parts: &Parts, mode: Option<String>, dest: Option<String>) -> bool {
    matches!(parts.method, http::Method::GET | http::Method::HEAD)
        && mode.as_deref() == Some("navigate")
        && dest.as_deref() == Some("document")
}

fn own_origin(dest: Destination<'_>) -> String {
    let host = dest.host.to_ascii_lowercase();
    if dest.port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{}", dest.port)
    }
}

pub(crate) fn decide<'r>(
    rules: impl IntoIterator<Item = &'r Rule>,
    dest: Destination<'_>,
    parts: &Parts,
    is_on: impl Fn(&Rule) -> bool,
    attach: bool,
) -> Decision<'r> {
    let rules: Vec<&'r Rule> = rules.into_iter().collect();
    let attach = attach && !sent_by_another_site(dest, parts);
    let facts = rules
        .iter()
        .map(|rule| {
            let hits = rule
                .dummy()
                .map_or_else(Vec::new, |dummy| scan::hits(dummy, parts));
            let attaches = attach
                && rule
                    .attach()
                    .is_some_and(|how| how.is_absent_from(&parts.headers));
            facts(
                rule,
                parts,
                !hits.is_empty(),
                attaches,
                &is_on,
                |location| hits.iter().any(|hit| hit.is_at(location)),
            )
        })
        .collect();
    decided(&rules, facts, dest, parts, attach)
}

pub(crate) fn decide_in_body<'r>(
    rule: &'r Rule,
    location: &Location,
    dest: Destination<'_>,
    parts: &Parts,
    overrides_method: bool,
    is_on: impl Fn(&Rule) -> bool,
) -> Decision<'r> {
    let mut facts = facts(rule, parts, true, false, is_on, |held| held == location);
    facts.methods_allowed &= !overrides_method;
    decided(&[rule], vec![facts], dest, parts, false)
}

fn decided<'r>(
    rules: &[&'r Rule],
    facts: Vec<decide::Rule<'_>>,
    dest: Destination<'_>,
    parts: &Parts,
    attach: bool,
) -> Decision<'r> {
    let to = decide::Destination {
        host: dest.host.as_bytes(),
        port: dest.port,
        path: parts.uri.path().as_bytes(),
    };
    match decide::decide(&facts, &to, attach) {
        decide::Decision::Pass => Decision::Pass,
        decide::Decision::Deny(rule) => Decision::Deny(rules[rule]),
        decide::Decision::Off(rule) => Decision::Off(rules[rule]),
        decide::Decision::NotAllowed(rule) => Decision::NotAllowed(rules[rule]),
        decide::Decision::Inject(edits) => Decision::Inject(
            edits
                .iter()
                .filter_map(|edit| {
                    let rule = rules[edit.rule];
                    let action = match edit.action {
                        decide::Action::Replace { location } => {
                            Action::Replace(locations(rule)[location])
                        }
                        decide::Action::Attach => Action::Attach(rule.attach()?),
                    };
                    Some(Edit { rule, action })
                })
                .collect(),
        ),
    }
}

fn locations(rule: &Rule) -> Vec<&Location> {
    let mut distinct: Vec<&Location> = Vec::new();
    for location in rule.bindings().iter().flat_map(|b| b.locations()) {
        if !distinct.contains(&location) {
            distinct.push(location);
        }
    }
    distinct
}

fn facts<'r>(
    rule: &'r Rule,
    parts: &Parts,
    has_dummy: bool,
    attaches: bool,
    is_on: impl Fn(&Rule) -> bool,
    holds_dummy: impl Fn(&Location) -> bool,
) -> decide::Rule<'r> {
    let concerned = has_dummy || attaches;
    let locations = locations(rule);
    let bindings = rule
        .bindings()
        .iter()
        .map(|binding| decide::Binding {
            host: binding.host().as_bytes(),
            port: binding.port(),
            path_prefix: binding.path_prefix(),
            spots: locations
                .iter()
                .enumerate()
                .filter(|(_, location)| binding.locations().contains(location))
                .map(|(id, location)| decide::Spot {
                    location: id,
                    has_dummy: holds_dummy(location),
                })
                .collect(),
        })
        .collect();
    let policy = rule.policy();
    decide::Rule {
        has_dummy,
        bindings,
        is_on: concerned && is_on(rule),
        attaches,
        methods_allowed: concerned
            && policy.allows_method(&parts.method, &parts.uri, &parts.headers),
        paths: policy.paths(),
        path_overridden: policy::overrides_path(&parts.headers),
    }
}

pub(crate) fn first_dummy_in<'r>(
    rules: impl IntoIterator<Item = &'r Rule>,
    parts: &Parts,
) -> Option<&'r Rule> {
    rules.into_iter().find(|rule| {
        rule.dummy()
            .is_some_and(|dummy| !scan::hits(dummy, parts).is_empty())
    })
}
