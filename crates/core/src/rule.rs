use std::collections::HashSet;

use http::HeaderName;
use http::header;
use secrecy::SecretString;
use serde::Deserialize;

use crate::dummy;
use crate::policy::{Limits, Policy, PolicyError};

pub const DEFAULT_PORT: u16 = 443;
pub const MIN_DUMMY_LEN: usize = 24;
pub const MAX_DUMMY_LEN: usize = 256;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub extra_hosts: Vec<String>,
    pub port: Option<u16>,
    pub path_prefix: Option<String>,
    pub secret: String,
    pub dummy: Option<String>,
    pub inject: InjectSpec,
    pub allow_methods: Option<Vec<String>>,
    pub allow_paths: Option<Vec<String>>,
    #[serde(default)]
    pub limits: Limits,
    pub base_url_prefix: Option<String>,
    pub env: Option<String>,
    #[serde(default)]
    pub off_by_default: bool,
    #[serde(default)]
    pub without_dummy: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectSpec {
    pub header: Option<String>,
    pub query: Option<String>,
    #[serde(default)]
    pub basic: bool,
    pub user: Option<String>,
    pub prefix: Option<String>,
    pub form: Option<String>,
    pub json: Option<String>,
    pub path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attach {
    Header { name: HeaderName, prefix: String },
    Basic { user: String },
}

impl Attach {
    pub fn is_absent_from(&self, headers: &http::HeaderMap) -> bool {
        match self {
            Attach::Header { name, .. } => !headers.contains_key(name),
            Attach::Basic { .. } => !headers.contains_key(header::AUTHORIZATION),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    Header(HeaderName),
    BasicAuth,
    Query(String),
    Form { path: String, field: String },
    Json { path: String, pointer: String },
}

impl Location {
    pub fn body_path(&self) -> Option<&str> {
        match self {
            Location::Form { path, .. } | Location::Json { path, .. } => Some(path),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Binding {
    host: String,
    port: u16,
    path_prefix: Option<String>,
    locations: Vec<Location>,
}

#[derive(Clone, Debug)]
pub enum SecretRef {
    Named(String),
    Inline(SecretString),
}

#[derive(Clone, Debug)]
pub struct Rule {
    name: String,
    dummy: Option<String>,
    secret: SecretRef,
    bindings: Vec<Binding>,
    policy: Policy,
    switch: Switch,
    attach: Option<Attach>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    pub name: String,
    pub off_by_default: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BindingError {
    #[error("host {0:?} must be a plain lowercase DNS name without port")]
    InvalidHost(String),
    #[error("port must not be 0")]
    InvalidPort,
    #[error(
        "path_prefix {0:?} must start with '/', use only printable ASCII without spaces, and contain no dot segments, '%', '?', '#' or '\\'"
    )]
    InvalidPathPrefix(String),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuleError {
    #[error("rule name {0:?} must be non-empty and use only letters, digits, '.', '_' or '-'")]
    InvalidName(String),
    #[error("rule {0:?} is defined more than once")]
    DuplicateName(String),
    #[error("rule {rule:?}: host {host:?} must be a plain lowercase DNS name without port")]
    InvalidHost { rule: String, host: String },
    #[error("rule {0:?}: port must not be 0")]
    InvalidPort(String),
    #[error(
        "rule {rule:?}: path_prefix {prefix:?} must start with '/', use only printable ASCII without spaces, and contain no dot segments, '%', '?', '#' or '\\'"
    )]
    InvalidPathPrefix { rule: String, prefix: String },
    #[error("rule {rule:?}: secret name {secret:?} must use only letters, digits, '.', '_' or '-'")]
    InvalidSecretName { rule: String, secret: String },
    #[error(
        "rule {0:?}: dummy must be {MIN_DUMMY_LEN}..={MAX_DUMMY_LEN} characters of A-Z, a-z, 0-9, '-', '.', '_' or '~'"
    )]
    InvalidDummy(String),
    #[error("rule {0:?}: dummy must not contain the prefixes reserved for issued OAuth tokens")]
    ReservedDummy(String),
    #[error("rules {0:?} and {1:?} have dummies where one contains the other")]
    OverlappingDummies(String, String),
    #[error("rule {0:?}: inject must name at least one of header, basic or query")]
    NoLocation(String),
    #[error("rule {rule:?}: header {header:?} cannot carry a credential")]
    InvalidHeader { rule: String, header: String },
    #[error("rule {0:?}: query parameter name must be non-empty")]
    InvalidQueryParam(String),
    #[error("rule {0:?}: must be bound to at least one destination")]
    Unbound(String),
    #[error("rule {rule:?}: {source}")]
    InvalidPolicy { rule: String, source: PolicyError },
    #[error("rule {0:?}: dummy is required unless the rule sets without_dummy = true")]
    MissingDummy(String),
    #[error("rule {0:?}: env names the variable that carries the dummy, and the rule has no dummy")]
    EnvWithoutDummy(String),
    #[error(
        "rule {0:?}: without_dummy needs inject to name exactly one of header or basic (a query parameter cannot be attached)"
    )]
    AttachLocation(String),
    #[error(
        "rule {0:?}: inject.user and inject.prefix apply only with without_dummy = true, user to basic and prefix to header"
    )]
    AttachFormatUnused(String),
    #[error(
        "rule {0:?}: without_dummy with basic needs inject.user, the user name sent with the secret"
    )]
    MissingBasicUser(String),
    #[error("rule {0:?}: inject.user must not contain ':' or control characters")]
    InvalidBasicUser(String),
    #[error("rule {0:?}: inject.prefix must be printable ASCII")]
    InvalidAttachPrefix(String),
    #[error(
        "rule {0:?}: without_dummy cannot be combined with base_url_prefix, because any page in a browser can reach the base URL listener"
    )]
    AttachWithBaseUrl(String),
    #[error("rules {0:?} and {1:?} both attach without a dummy to {2}")]
    OverlappingAttach(String, String, String),
    #[error(
        "rule {0:?}: inject.form or inject.json needs inject.path, the exact path the sign-in form is sent to, and cannot be combined with each other, header, basic or query"
    )]
    BodyLocation(String),
    #[error(
        "rule {rule:?}: inject.path {path:?} must start with '/', use only printable ASCII without spaces, and contain no dot segments, '%', '?', '#' or '\\'"
    )]
    InvalidBodyPath { rule: String, path: String },
    #[error("rule {0:?}: inject.form must name a field, without control characters")]
    InvalidFormField(String),
    #[error(
        "rule {0:?}: inject.json must be a JSON pointer to a field, such as \"/user/password\""
    )]
    InvalidJsonPointer(String),
}

impl Binding {
    pub fn new(
        host: &str,
        port: u16,
        path_prefix: Option<String>,
        locations: Vec<Location>,
    ) -> Result<Self, BindingError> {
        let host = host.to_ascii_lowercase();
        if !is_dns_name(&host) {
            return Err(BindingError::InvalidHost(host));
        }
        if port == 0 {
            return Err(BindingError::InvalidPort);
        }
        if let Some(prefix) = &path_prefix
            && !is_clean_path_prefix(prefix)
        {
            return Err(BindingError::InvalidPathPrefix(prefix.clone()));
        }
        Ok(Self {
            host,
            port,
            path_prefix,
            locations,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn locations(&self) -> &[Location] {
        &self.locations
    }

    pub(crate) fn applies_to(&self, host: &str, port: u16, path: &str) -> bool {
        self.host.eq_ignore_ascii_case(host)
            && self.port == port
            && self
                .path_prefix
                .as_deref()
                .is_none_or(|prefix| path_is_under(path, prefix))
    }
}

impl Rule {
    pub fn new(
        name: String,
        dummy: String,
        secret: SecretRef,
        bindings: Vec<Binding>,
    ) -> Result<Self, RuleError> {
        Self::checked(name, Some(dummy), secret, bindings)
    }

    fn checked(
        name: String,
        dummy: Option<String>,
        secret: SecretRef,
        bindings: Vec<Binding>,
    ) -> Result<Self, RuleError> {
        if !is_identifier(&name) {
            return Err(RuleError::InvalidName(name));
        }
        if let SecretRef::Named(secret) = &secret
            && !is_identifier(secret)
        {
            return Err(RuleError::InvalidSecretName {
                rule: name,
                secret: secret.clone(),
            });
        }
        if let Some(dummy) = &dummy {
            if !is_valid_dummy(dummy) {
                return Err(RuleError::InvalidDummy(name));
            }
            if dummy::ISSUED_PREFIXES
                .iter()
                .any(|prefix| dummy.contains(prefix))
            {
                return Err(RuleError::ReservedDummy(name));
            }
        }
        if bindings.is_empty() {
            return Err(RuleError::Unbound(name));
        }
        Ok(Self {
            switch: Switch {
                name: name.clone(),
                off_by_default: false,
            },
            name,
            dummy,
            secret,
            bindings,
            policy: Policy::default(),
            attach: None,
        })
    }

    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_switch(mut self, switch: Switch) -> Self {
        self.switch = switch;
        self
    }

    pub fn issued(
        name: String,
        dummy: String,
        secret: SecretString,
        bindings: Vec<Binding>,
    ) -> Self {
        Self {
            switch: Switch {
                name: name.clone(),
                off_by_default: false,
            },
            name,
            dummy: Some(dummy),
            secret: SecretRef::Inline(secret),
            bindings,
            policy: Policy::default(),
            attach: None,
        }
    }

    pub fn from_spec(spec: RuleSpec) -> Result<Self, RuleError> {
        let RuleSpec {
            name,
            host,
            extra_hosts,
            port,
            path_prefix,
            secret,
            dummy,
            inject,
            allow_methods,
            allow_paths,
            limits,
            base_url_prefix,
            env,
            off_by_default,
            without_dummy,
        } = spec;
        if !is_identifier(&name) {
            return Err(RuleError::InvalidName(name));
        }
        if dummy.is_none() && !without_dummy {
            return Err(RuleError::MissingDummy(name));
        }
        if dummy.is_none() && env.is_some() {
            return Err(RuleError::EnvWithoutDummy(name));
        }
        if without_dummy && base_url_prefix.is_some() {
            return Err(RuleError::AttachWithBaseUrl(name));
        }
        let attach = attachment(&name, &inject, without_dummy)?;
        let locations = locations(&name, inject)?;
        let bindings = std::iter::once(&host)
            .chain(&extra_hosts)
            .map(|host| {
                Binding::new(
                    host,
                    port.unwrap_or(DEFAULT_PORT),
                    path_prefix.clone(),
                    locations.clone(),
                )
                .map_err(|err| match err {
                    BindingError::InvalidHost(host) => RuleError::InvalidHost {
                        rule: name.clone(),
                        host,
                    },
                    BindingError::InvalidPort => RuleError::InvalidPort(name.clone()),
                    BindingError::InvalidPathPrefix(prefix) => RuleError::InvalidPathPrefix {
                        rule: name.clone(),
                        prefix,
                    },
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let policy = Policy::new(allow_methods, allow_paths, limits).map_err(|source| {
            RuleError::InvalidPolicy {
                rule: name.clone(),
                source,
            }
        })?;
        let switch = Switch {
            name: name.clone(),
            off_by_default,
        };
        let mut rule = Self::checked(name, dummy, SecretRef::Named(secret), bindings)?
            .with_policy(policy)
            .with_switch(switch);
        rule.attach = attach;
        Ok(rule)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn dummy(&self) -> Option<&str> {
        self.dummy.as_deref()
    }

    pub fn attach(&self) -> Option<&Attach> {
        self.attach.as_ref()
    }

    pub fn secret(&self) -> &SecretRef {
        &self.secret
    }

    pub fn secret_name(&self) -> Option<&str> {
        match &self.secret {
            SecretRef::Named(name) => Some(name),
            SecretRef::Inline(_) => None,
        }
    }

    pub fn bindings(&self) -> &[Binding] {
        &self.bindings
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn switch(&self) -> &Switch {
        &self.switch
    }

    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.bindings.iter().map(Binding::host)
    }
}

pub(crate) fn validate(rules: Vec<Rule>) -> Result<Vec<Rule>, RuleError> {
    let mut names = HashSet::new();
    for rule in &rules {
        if !names.insert(rule.name.as_str()) {
            return Err(RuleError::DuplicateName(rule.name.clone()));
        }
    }
    for (i, a) in rules.iter().enumerate() {
        for b in &rules[i + 1..] {
            if let (Some(x), Some(y)) = (&a.dummy, &b.dummy)
                && (x.contains(y.as_str()) || y.contains(x.as_str()))
            {
                return Err(RuleError::OverlappingDummies(
                    a.name.clone(),
                    b.name.clone(),
                ));
            }
            if a.attach.is_some()
                && b.attach.is_some()
                && let Some(shared) = a.bindings.iter().find(|x| {
                    b.bindings
                        .iter()
                        .any(|y| x.host == y.host && x.port == y.port)
                })
            {
                return Err(RuleError::OverlappingAttach(
                    a.name.clone(),
                    b.name.clone(),
                    format!("{}:{}", shared.host, shared.port),
                ));
            }
        }
    }
    Ok(rules)
}

fn attachment(
    rule: &str,
    inject: &InjectSpec,
    without_dummy: bool,
) -> Result<Option<Attach>, RuleError> {
    if !without_dummy {
        if inject.user.is_some() || inject.prefix.is_some() {
            return Err(RuleError::AttachFormatUnused(rule.to_string()));
        }
        return Ok(None);
    }
    match (&inject.header, inject.basic, &inject.query) {
        (Some(header), false, None) => {
            if inject.user.is_some() {
                return Err(RuleError::AttachFormatUnused(rule.to_string()));
            }
            let prefix = inject.prefix.clone().unwrap_or_default();
            if !prefix.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
                return Err(RuleError::InvalidAttachPrefix(rule.to_string()));
            }
            let name = HeaderName::from_bytes(header.as_bytes())
                .ok()
                .filter(|name| !is_forbidden_header(name))
                .ok_or_else(|| RuleError::InvalidHeader {
                    rule: rule.to_string(),
                    header: header.clone(),
                })?;
            Ok(Some(Attach::Header { name, prefix }))
        }
        (None, true, None) => {
            if inject.prefix.is_some() {
                return Err(RuleError::AttachFormatUnused(rule.to_string()));
            }
            let user = inject
                .user
                .clone()
                .ok_or_else(|| RuleError::MissingBasicUser(rule.to_string()))?;
            if user.contains(':') || user.chars().any(char::is_control) {
                return Err(RuleError::InvalidBasicUser(rule.to_string()));
            }
            Ok(Some(Attach::Basic { user }))
        }
        _ => Err(RuleError::AttachLocation(rule.to_string())),
    }
}

fn locations(rule: &str, inject: InjectSpec) -> Result<Vec<Location>, RuleError> {
    if let Some(location) = body_location(rule, &inject)? {
        return Ok(vec![location]);
    }
    let mut locations = Vec::new();
    if let Some(name) = inject.header {
        let header = HeaderName::from_bytes(name.as_bytes())
            .ok()
            .filter(|header| !is_forbidden_header(header))
            .ok_or_else(|| RuleError::InvalidHeader {
                rule: rule.to_string(),
                header: name,
            })?;
        locations.push(Location::Header(header));
    }
    if inject.basic {
        locations.push(Location::BasicAuth);
    }
    if let Some(param) = inject.query {
        if param.is_empty() {
            return Err(RuleError::InvalidQueryParam(rule.to_string()));
        }
        locations.push(Location::Query(param));
    }
    if locations.is_empty() {
        return Err(RuleError::NoLocation(rule.to_string()));
    }
    Ok(locations)
}

fn body_location(rule: &str, inject: &InjectSpec) -> Result<Option<Location>, RuleError> {
    let misplaced = || RuleError::BodyLocation(rule.to_string());
    if inject.form.is_none() && inject.json.is_none() {
        return match inject.path {
            Some(_) => Err(misplaced()),
            None => Ok(None),
        };
    }
    if (inject.form.is_some() && inject.json.is_some())
        || inject.header.is_some()
        || inject.basic
        || inject.query.is_some()
    {
        return Err(misplaced());
    }
    let path = inject.path.clone().ok_or_else(misplaced)?;
    if !is_clean_path_prefix(&path) {
        return Err(RuleError::InvalidBodyPath {
            rule: rule.to_string(),
            path,
        });
    }
    if let Some(field) = &inject.form {
        if field.is_empty() || field.chars().any(char::is_control) {
            return Err(RuleError::InvalidFormField(rule.to_string()));
        }
        return Ok(Some(Location::Form {
            path,
            field: field.clone(),
        }));
    }
    let pointer = inject.json.clone().unwrap_or_default();
    if pointer.len() < 2 || !pointer.starts_with('/') || pointer.chars().any(char::is_control) {
        return Err(RuleError::InvalidJsonPointer(rule.to_string()));
    }
    Ok(Some(Location::Json { path, pointer }))
}

fn is_forbidden_header(header: &HeaderName) -> bool {
    [
        header::HOST,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::CONNECTION,
        header::UPGRADE,
        header::TE,
        header::TRAILER,
        header::PROXY_AUTHORIZATION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ]
    .contains(header)
}

pub fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_dns_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(crate) fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

pub fn is_valid_dummy(dummy: &str) -> bool {
    (MIN_DUMMY_LEN..=MAX_DUMMY_LEN).contains(&dummy.len()) && dummy.bytes().all(is_unreserved)
}

pub(crate) fn is_clean_path_prefix(prefix: &str) -> bool {
    prefix.starts_with('/')
        && prefix.bytes().all(|b| b.is_ascii_graphic())
        && !prefix.contains(['%', '?', '#', '\\'])
        && !has_dot_segment(prefix)
}

fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|segment| {
        let name = segment.split(';').next().unwrap_or(segment);
        name == "." || name == ".."
    })
}

fn has_encoded_separator(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["%2e", "%2f", "%5c"]
        .iter()
        .any(|encoded| lower.contains(encoded))
}

pub(crate) fn path_is_under(path: &str, prefix: &str) -> bool {
    if path.contains('\\') || has_dot_segment(path) || has_encoded_separator(path) {
        return false;
    }
    match path.strip_prefix(prefix) {
        Some(rest) => prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}
