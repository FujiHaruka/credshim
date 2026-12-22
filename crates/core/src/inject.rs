use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use credshim_verified::replace;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use http::request::Parts;
use http::uri::PathAndQuery;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::body::{self, Placement};
use crate::policy::{self, Limiter, OverLimit, Permit};
use crate::rule::{Attach, Location, Rule, SecretRef};
use crate::rules::{self, Action, Decision, Destination, Edit, RuleSet};
use crate::scan;
use crate::scrub::Scrubber;
use crate::switch::Switches;

pub const SCRUBBED_WITHOUT_DUMMY: &str = "credshim-scrubbed";
pub const MAX_SIGN_IN_BODY: usize = 64 * 1024;

const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Default)]
pub struct Secrets(HashMap<String, SecretString>);

impl Secrets {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, value: SecretString) {
        self.0.insert(name.into(), value);
    }

    fn get(&self, name: &str) -> Option<&SecretString> {
        self.0.get(name)
    }
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InjectorError {
    #[error("rule {rule:?} needs secret {secret:?}, which is not in the secret store")]
    MissingSecret { rule: String, secret: String },
    #[error("secret {secret:?} is empty")]
    EmptySecret { secret: String },
    #[error(
        "secret {secret:?} cannot be placed in an HTTP header: it contains control characters or surrounding whitespace"
    )]
    NotHeaderSafe { secret: String },
}

#[derive(Debug, thiserror::Error)]
#[error("could not rewrite the request for rule {rule:?}")]
pub struct InjectError {
    pub rule: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Injected(Vec<String>),
    Denied(String),
    Off { rule: String, switch: String },
    NotAllowed(String),
}

#[derive(Debug)]
pub enum BodyVerdict {
    Untouched,
    Replaced {
        rules: Vec<String>,
        body: Zeroizing<Vec<u8>>,
    },
    Misplaced(String),
    Off {
        rule: String,
        switch: String,
    },
    NotAllowed(String),
}

pub trait TokenResolver: Send + Sync + fmt::Debug {
    fn resolve(&self, dummy: &str) -> Option<Rule>;

    fn generation(&self) -> u64 {
        0
    }

    fn issued(&self) -> Vec<(String, SecretString)> {
        Vec::new()
    }
}

pub trait ScrubSource: Send + Sync + fmt::Debug {
    fn generation(&self) -> u64;

    fn pairs(&self) -> Vec<(SecretString, String)>;
}

#[derive(Debug, Default)]
pub struct Injector {
    rules: RuleSet,
    secrets: Secrets,
    tokens: Option<Arc<dyn TokenResolver>>,
    also_scrub: Vec<(SecretString, String)>,
    scrub_sources: Vec<Arc<dyn ScrubSource>>,
    scrubber: Mutex<Option<(u64, Arc<Scrubber>)>>,
    limiter: Arc<Limiter>,
    switches: Arc<Switches>,
}

impl Injector {
    pub fn new(rules: RuleSet, secrets: Secrets) -> Result<Self, InjectorError> {
        for rule in rules.rules() {
            let Some(name) = rule.secret_name() else {
                continue;
            };
            let secret = secrets
                .get(name)
                .ok_or_else(|| InjectorError::MissingSecret {
                    rule: rule.name().to_string(),
                    secret: name.to_string(),
                })?;
            check_secret(rule, name, secret)?;
        }
        Ok(Self {
            rules,
            secrets,
            tokens: None,
            also_scrub: Vec::new(),
            scrub_sources: Vec::new(),
            scrubber: Mutex::default(),
            limiter: Arc::default(),
            switches: Arc::default(),
        })
    }

    pub fn with_tokens(mut self, tokens: Arc<dyn TokenResolver>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    pub fn also_scrub(mut self, pairs: Vec<(SecretString, String)>) -> Self {
        self.also_scrub = pairs;
        self
    }

    pub fn with_scrub_source(mut self, source: Arc<dyn ScrubSource>) -> Self {
        self.scrub_sources.push(source);
        self
    }

    pub fn with_limiter(mut self, limiter: Arc<Limiter>) -> Self {
        self.limiter = limiter;
        self
    }

    pub fn limiter(&self) -> Arc<Limiter> {
        self.limiter.clone()
    }

    pub fn with_switches(mut self, switches: Arc<Switches>) -> Self {
        self.switches = switches;
        self
    }

    pub fn is_on(&self, switch: &crate::rule::Switch) -> bool {
        self.switches.allows(switch)
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    pub fn unscrubbable_rules(&self) -> Vec<&str> {
        self.rules
            .rules()
            .iter()
            .filter(|rule| {
                let secret = match rule.secret() {
                    SecretRef::Named(name) => self.secrets.get(name),
                    SecretRef::Inline(secret) => Some(secret),
                };
                secret.is_some_and(|secret| {
                    secret.expose_secret().len() < crate::scrub::MIN_SCRUB_LEN
                })
            })
            .map(Rule::name)
            .collect()
    }

    pub fn admit(&self, applied: &[String]) -> Result<Permit, OverLimit> {
        let limits = applied.iter().filter_map(|name| {
            let rule = self.rules.rules().iter().find(|rule| rule.name() == name)?;
            Some((rule.name(), rule.policy().limits()))
        });
        self.limiter.admit(
            limits,
            std::time::Instant::now(),
            std::time::SystemTime::now(),
        )
    }

    pub fn scrubber(&self) -> Arc<Scrubber> {
        let generation = self
            .tokens
            .as_ref()
            .map_or(0, |tokens| tokens.generation())
            .wrapping_add(
                self.scrub_sources
                    .iter()
                    .fold(0, |sum: u64, source| sum.wrapping_add(source.generation())),
            );
        let mut cached = self
            .scrubber
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((built, scrubber)) = cached.as_ref()
            && *built == generation
        {
            return scrubber.clone();
        }
        let issued = self
            .tokens
            .as_ref()
            .map(|tokens| tokens.issued())
            .unwrap_or_default();
        let statics = self.rules.rules().iter().filter_map(|rule| {
            let secret = match rule.secret() {
                SecretRef::Named(name) => self.secrets.get(name)?,
                SecretRef::Inline(secret) => secret,
            };
            Some((secret, rule.dummy().unwrap_or(SCRUBBED_WITHOUT_DUMMY)))
        });
        let sourced: Vec<_> = self
            .scrub_sources
            .iter()
            .flat_map(|source| source.pairs())
            .collect();
        let extra = self
            .also_scrub
            .iter()
            .chain(&sourced)
            .map(|(real, replacement)| (real, replacement.as_str()));
        let scrubber =
            Arc::new(Scrubber::new(statics.chain(extra).chain(
                issued.iter().map(|(dummy, real)| (real, dummy.as_str())),
            )));
        *cached = Some((generation, scrubber.clone()));
        scrubber
    }

    pub fn first_dummy_in(&self, parts: &Parts) -> Option<String> {
        let issued = self.issued_in(parts);
        rules::first_dummy_in(self.rules.rules().iter().chain(&issued), parts)
            .map(|rule| rule.name().to_string())
    }

    fn issued_in(&self, parts: &Parts) -> Vec<Rule> {
        let Some(tokens) = &self.tokens else {
            return Vec::new();
        };
        scan::issued_tokens(parts)
            .iter()
            .filter_map(|dummy| tokens.resolve(dummy))
            .collect()
    }

    pub fn apply(&self, dest: Destination<'_>, parts: &mut Parts) -> Result<Verdict, InjectError> {
        self.decide_and_apply(dest, parts, true)
    }

    pub fn apply_without_attaching(
        &self,
        dest: Destination<'_>,
        parts: &mut Parts,
    ) -> Result<Verdict, InjectError> {
        self.decide_and_apply(dest, parts, false)
    }

    fn decide_and_apply(
        &self,
        dest: Destination<'_>,
        parts: &mut Parts,
        attach: bool,
    ) -> Result<Verdict, InjectError> {
        let issued = self.issued_in(parts);
        let is_on = |rule: &Rule| self.is_on(rule.switch());
        let rules = self.rules.rules().iter().chain(&issued);
        match rules::decide(rules, dest, parts, is_on, attach) {
            Decision::Pass => Ok(Verdict::Pass),
            Decision::Deny(rule) => Ok(Verdict::Denied(rule.name().to_string())),
            Decision::Off(rule) => Ok(Verdict::Off {
                rule: rule.name().to_string(),
                switch: rule.switch().name.clone(),
            }),
            Decision::NotAllowed(rule) => Ok(Verdict::NotAllowed(rule.name().to_string())),
            Decision::Inject(edits) => {
                let mut applied: Vec<String> = Vec::new();
                for edit in edits {
                    self.substitute(edit, parts).ok_or_else(|| InjectError {
                        rule: edit.rule().name().to_string(),
                    })?;
                    let name = edit.rule().name();
                    if !applied.iter().any(|seen| seen == name) {
                        applied.push(name.to_string());
                    }
                }
                Ok(Verdict::Injected(applied))
            }
        }
    }

    pub fn sign_in_rule(&self, dest: Destination<'_>, parts: &Parts) -> Option<&str> {
        self.sign_in_fields(dest, parts)
            .first()
            .map(|(rule, _)| rule.name())
    }

    fn sign_in_fields(&self, dest: Destination<'_>, parts: &Parts) -> Vec<(&Rule, &Location)> {
        if parts.method != http::Method::POST {
            return Vec::new();
        }
        let path = parts.uri.path();
        self.rules
            .rules()
            .iter()
            .flat_map(|rule| {
                rule.bindings()
                    .iter()
                    .filter(move |binding| binding.applies_to(dest.host, dest.port, path))
                    .flat_map(|binding| binding.locations())
                    .filter(|location| {
                        location.body_path() == Some(path)
                            && body::accepts(location, &parts.headers)
                    })
                    .map(move |location| (rule, location))
            })
            .collect()
    }

    pub fn apply_to_body(
        &self,
        dest: Destination<'_>,
        parts: &Parts,
        sent: &[u8],
    ) -> Result<BodyVerdict, InjectError> {
        let mut rewritten: Option<Zeroizing<Vec<u8>>> = None;
        let mut applied: Vec<String> = Vec::new();
        for (rule, location) in self.sign_in_fields(dest, parts) {
            let Some(dummy) = rule.dummy() else {
                continue;
            };
            let current = rewritten.as_deref().map_or(sent, Vec::as_slice);
            let placement = body::place(location, current, dummy);
            if placement == Placement::Absent {
                continue;
            }
            let name = rule.name().to_string();
            if placement == Placement::Misplaced {
                return Ok(BodyVerdict::Misplaced(name));
            }
            let overrides = policy::overrides_method(&parts.uri, &parts.headers)
                || matches!(
                    placement,
                    Placement::Form {
                        overrides_method: true,
                        ..
                    }
                );
            let is_on = |rule: &Rule| self.is_on(rule.switch());
            match rules::decide_in_body(rule, location, dest, parts, overrides, is_on) {
                Decision::Inject(_) => {}
                Decision::Off(_) => {
                    return Ok(BodyVerdict::Off {
                        switch: rule.switch().name.clone(),
                        rule: name,
                    });
                }
                Decision::NotAllowed(_) => return Ok(BodyVerdict::NotAllowed(name)),
                Decision::Pass | Decision::Deny(_) => return Err(InjectError { rule: name }),
            }
            let secret = match rule.secret() {
                SecretRef::Named(secret) => self.secrets.get(secret),
                SecretRef::Inline(secret) => Some(secret),
            }
            .ok_or_else(|| InjectError { rule: name.clone() })?
            .expose_secret();
            let replaced = match placement {
                Placement::Form { index, .. } => replace_in_form(current, index, secret),
                Placement::Json { at } => replace_in_json(current, at, dummy.len(), secret),
                Placement::Absent | Placement::Misplaced => None,
            }
            .ok_or_else(|| InjectError { rule: name.clone() })?;
            rewritten = Some(replaced);
            if !applied.contains(&name) {
                applied.push(name);
            }
        }
        Ok(match rewritten {
            Some(body) => BodyVerdict::Replaced {
                rules: applied,
                body,
            },
            None => BodyVerdict::Untouched,
        })
    }

    fn substitute(&self, edit: Edit<'_>, parts: &mut Parts) -> Option<()> {
        let rule = edit.rule();
        let secret = match rule.secret() {
            SecretRef::Named(name) => self.secrets.get(name)?,
            SecretRef::Inline(secret) => secret,
        }
        .expose_secret()
        .as_bytes();
        let location = match edit.action() {
            Action::Attach(how) => return attach(parts, how, secret),
            Action::Replace(location) => location,
        };
        let dummy = rule.dummy()?;
        match location {
            Location::Header(name) => replace_in_header(parts, name, dummy.as_bytes(), secret),
            Location::BasicAuth => replace_in_basic(parts, dummy.as_bytes(), secret),
            Location::Query(param) => replace_in_query(parts, param, dummy, secret),
            Location::Form { .. } | Location::Json { .. } => None,
        }
    }
}

fn check_secret(rule: &Rule, name: &str, secret: &SecretString) -> Result<(), InjectorError> {
    let value = secret.expose_secret();
    if value.is_empty() {
        return Err(InjectorError::EmptySecret {
            secret: name.to_string(),
        });
    }
    let needs_header_safe = rule
        .bindings()
        .iter()
        .flat_map(|binding| binding.locations())
        .any(|location| matches!(location, Location::Header(_)));
    let header_safe = value.trim() == value && HeaderValue::from_str(value).is_ok();
    if needs_header_safe && !header_safe {
        return Err(InjectorError::NotHeaderSafe {
            secret: name.to_string(),
        });
    }
    Ok(())
}

fn attach(parts: &mut Parts, how: &Attach, secret: &[u8]) -> Option<()> {
    let (name, value) = match how {
        Attach::Header { name, prefix } => {
            let mut value = Zeroizing::new(prefix.as_bytes().to_vec());
            value.extend_from_slice(secret);
            (name.clone(), HeaderValue::from_bytes(&value).ok()?)
        }
        Attach::Basic { user } => {
            let mut credentials = Zeroizing::new(user.as_bytes().to_vec());
            credentials.push(b':');
            credentials.extend_from_slice(secret);
            let encoded = Zeroizing::new(format!("Basic {}", STANDARD.encode(&*credentials)));
            (AUTHORIZATION, HeaderValue::from_str(&encoded).ok()?)
        }
    };
    parts.headers.insert(name, sensitive(value));
    Some(())
}

fn replace_in_header(
    parts: &mut Parts,
    name: &HeaderName,
    dummy: &[u8],
    secret: &[u8],
) -> Option<()> {
    let values: Vec<HeaderValue> = parts.headers.get_all(name).iter().cloned().collect();
    parts.headers.remove(name);
    for value in values {
        let value = if scan::contains(value.as_bytes(), dummy) {
            let replaced = replace_all(value.as_bytes(), dummy, secret);
            sensitive(HeaderValue::from_bytes(&replaced).ok()?)
        } else {
            value
        };
        parts.headers.append(name.clone(), value);
    }
    Some(())
}

fn replace_in_basic(parts: &mut Parts, dummy: &[u8], secret: &[u8]) -> Option<()> {
    let values: Vec<HeaderValue> = parts
        .headers
        .get_all(AUTHORIZATION)
        .iter()
        .cloned()
        .collect();
    parts.headers.remove(AUTHORIZATION);
    for value in values {
        let value = match scan::decode_basic(&value).map(Zeroizing::new) {
            Some(decoded) if scan::contains(&decoded, dummy) => {
                let replaced = replace_all(&decoded, dummy, secret);
                let encoded = Zeroizing::new(format!("Basic {}", STANDARD.encode(&*replaced)));
                sensitive(HeaderValue::from_str(&encoded).ok()?)
            }
            _ => value,
        };
        parts.headers.append(AUTHORIZATION, value);
    }
    Some(())
}

fn replace_in_query(parts: &mut Parts, param: &str, dummy: &str, secret: &[u8]) -> Option<()> {
    let query = parts.uri.query()?;
    let encoded_secret = Zeroizing::new(percent_encode(secret, QUERY_VALUE).to_string());
    let rewritten: Zeroizing<Vec<String>> = Zeroizing::new(
        scan::query_pairs(query)
            .zip(query.split('&'))
            .map(|((name, value), raw)| {
                if scan::decode(name) != param.as_bytes() {
                    return raw.to_string();
                }
                if value.contains(dummy) && !follows_an_escape(value, dummy) {
                    return format!("{name}={}", value.replace(dummy, &encoded_secret));
                }
                let decoded = Zeroizing::new(scan::decode(value));
                if !scan::contains(&decoded, dummy.as_bytes()) {
                    return raw.to_string();
                }
                let replaced = replace_all(&decoded, dummy.as_bytes(), secret);
                let reencoded = percent_encode(&replaced, QUERY_VALUE);
                format!("{name}={reencoded}")
            })
            .collect(),
    );
    let rewritten = Zeroizing::new(rewritten.join("&"));
    let path_and_query =
        PathAndQuery::try_from(format!("{}?{}", parts.uri.path(), rewritten.as_str())).ok()?;
    let mut uri = std::mem::take(&mut parts.uri).into_parts();
    uri.path_and_query = Some(path_and_query);
    parts.uri = http::Uri::from_parts(uri).ok()?;
    Some(())
}

fn replace_in_form(body: &[u8], index: usize, secret: &str) -> Option<Zeroizing<Vec<u8>>> {
    let pairs: Vec<&[u8]> = body::form_pairs(body).take(index + 1).collect();
    let (raw, earlier) = pairs.split_last().filter(|_| pairs.len() == index + 1)?;
    let start: usize = earlier.iter().map(|pair| pair.len() + 1).sum();
    let name = raw.split(|&b| b == b'=').next()?;
    let mut value = Zeroizing::new(Vec::with_capacity(1 + secret.len() * 3));
    value.push(b'=');
    for piece in form_urlencoded::byte_serialize(secret.as_bytes()) {
        value.extend_from_slice(piece.as_bytes());
    }
    spliced(body, start + name.len(), start + raw.len(), &value)
}

fn replace_in_json(body: &[u8], at: usize, len: usize, secret: &str) -> Option<Zeroizing<Vec<u8>>> {
    let quoted = Zeroizing::new(serde_json::to_string(secret).ok()?);
    let escaped = quoted.get(1..quoted.len().checked_sub(1)?)?;
    spliced(body, at, at.checked_add(len)?, escaped.as_bytes())
}

fn spliced(body: &[u8], from: usize, to: usize, with: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if from > to || to > body.len() {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() + with.len()));
    replace::splice(body, from, to, with, &mut out);
    Some(out)
}

fn follows_an_escape(value: &str, dummy: &str) -> bool {
    value
        .match_indices(dummy)
        .any(|(at, _)| value.as_bytes()[at.saturating_sub(2)..at].contains(&b'%'))
}

fn replace_all(haystack: &[u8], needle: &[u8], with: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(haystack.len() + with.len()));
    replace::replace_all(haystack, needle, with, &mut out);
    out
}

fn sensitive(mut value: HeaderValue) -> HeaderValue {
    value.set_sensitive(true);
    value
}
