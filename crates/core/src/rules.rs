use http::request::Parts;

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

pub(crate) fn decide<'r>(
    rules: impl IntoIterator<Item = &'r Rule>,
    dest: Destination<'_>,
    parts: &Parts,
    is_on: impl Fn(&Rule) -> bool,
    attach: bool,
) -> Decision<'r> {
    let rules: Vec<&'r Rule> = rules.into_iter().collect();
    let mut edits: Vec<Edit<'r>> = Vec::new();
    for &rule in &rules {
        let Some(dummy) = rule.dummy() else {
            continue;
        };
        let hits = scan::hits(dummy, parts);
        if hits.is_empty() {
            continue;
        }
        let mut bound = rule
            .bindings()
            .iter()
            .filter(|binding| binding.applies_to(dest.host, dest.port, parts.uri.path()))
            .peekable();
        if bound.peek().is_none() {
            return Decision::Deny(rule);
        }
        if !is_on(rule) {
            return Decision::Off(rule);
        }
        for location in bound.flat_map(|binding| binding.locations()) {
            let hit = hits.iter().any(|hit| hit.is_at(location));
            let action = Action::Replace(location);
            let seen = edits
                .iter()
                .any(|edit| std::ptr::eq(edit.rule, rule) && edit.action == action);
            if hit && !seen {
                edits.push(Edit { rule, action });
            }
        }
    }
    if attach {
        for &rule in &rules {
            let Some(how) = rule.attach() else {
                continue;
            };
            let replacing = edits.iter().any(|edit| std::ptr::eq(edit.rule, rule));
            let bound = rule
                .bindings()
                .iter()
                .any(|binding| binding.applies_to(dest.host, dest.port, parts.uri.path()));
            if !replacing && bound && how.is_absent_from(&parts.headers) && is_on(rule) {
                edits.push(Edit {
                    rule,
                    action: Action::Attach(how),
                });
            }
        }
    }
    if let Some(edit) = edits.iter().find(|edit| {
        !edit
            .rule
            .policy()
            .allows(&parts.method, &parts.uri, &parts.headers)
    }) {
        return Decision::NotAllowed(edit.rule);
    }
    if edits.is_empty() {
        Decision::Pass
    } else {
        Decision::Inject(edits)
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
