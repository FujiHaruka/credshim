use std::collections::{BTreeSet, HashSet};
use std::time::Duration;

use credshim_core::dummy::ISSUED_PREFIXES;
use credshim_core::rule::{MAX_DUMMY_LEN, MIN_DUMMY_LEN, is_identifier, is_valid_dummy};
use credshim_core::{Limits, Switch};
use serde::Deserialize;

use crate::auth::Scope;
use crate::hosts::CUSTOMER_HOSTED_SERVICES;
use crate::sso::{SsoSession, SsoSessionError};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsKeySpec {
    pub name: String,
    pub dummy_access_key_id: Option<String>,
    pub takes_over: Option<String>,
    #[serde(default)]
    pub off_by_default: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub services: Option<Vec<String>>,
    pub regions: Option<Vec<String>>,
    pub operations: Option<Vec<String>>,
    pub eks_clusters: Option<Vec<String>>,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsSsoRoleSpec {
    pub name: String,
    pub dummy_access_key_id: Option<String>,
    pub takes_over: Option<String>,
    #[serde(default)]
    pub off_by_default: bool,
    pub session: String,
    pub account_id: String,
    pub role_name: String,
    pub services: Option<Vec<String>>,
    pub regions: Option<Vec<String>>,
    pub operations: Option<Vec<String>>,
    pub eks_clusters: Option<Vec<String>>,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsAssumeRoleSpec {
    pub name: String,
    pub dummy_access_key_id: String,
    pub source: String,
    pub role_arn: String,
    pub role_session_name: Option<String>,
    pub duration_seconds: Option<u64>,
    pub services: Option<Vec<String>>,
    pub regions: Option<Vec<String>>,
    pub operations: Option<Vec<String>>,
    pub eks_clusters: Option<Vec<String>>,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Static {
        access_key_id: String,
        secret_access_key: String,
    },
    Sso(SsoRole),
    AssumeRole(AssumedRole),
}

pub const DEFAULT_ASSUME_DURATION: Duration = Duration::from_secs(3600);
const ASSUME_DURATION_SECONDS: std::ops::RangeInclusive<u64> = 900..=43200;
const SESSION_NAME_LEN: std::ops::RangeInclusive<usize> = 2..=64;
const MAX_ROLE_PATH: usize = 576;
const PARTITIONS: [(&str, &str); 3] = [
    ("aws", "us-east-1"),
    ("aws-cn", "cn-north-1"),
    ("aws-us-gov", "us-gov-west-1"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssumedRole {
    pub source: String,
    pub role_arn: String,
    pub session_name: String,
    pub duration: Duration,
}

impl AssumedRole {
    pub fn sts_region(&self) -> &'static str {
        let partition = self.role_arn.split(':').nth(1).unwrap_or_default();
        PARTITIONS
            .iter()
            .find(|(name, _)| *name == partition)
            .map_or("us-east-1", |&(_, region)| region)
    }

    pub fn sts_host(&self) -> String {
        crate::eks::sts_host(self.sts_region())
    }
}

pub fn is_role_arn(arn: &str) -> bool {
    let mut fields = arn.splitn(6, ':');
    let (Some("arn"), Some(partition), Some("iam"), Some(""), Some(account), Some(resource)) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return false;
    };
    PARTITIONS.iter().any(|(name, _)| *name == partition)
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && resource.strip_prefix("role/").is_some_and(|path| {
            !path.is_empty()
                && path.len() <= MAX_ROLE_PATH
                && !path.starts_with('/')
                && !path.ends_with('/')
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-/".contains(&b))
        })
}

fn is_session_name(name: &str) -> bool {
    SESSION_NAME_LEN.contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
}

fn default_session_name(rule: &str) -> String {
    format!("credshim-{rule}")
        .chars()
        .take(*SESSION_NAME_LEN.end())
        .collect()
}

pub fn assumed_from<'r>(rules: &'r [AwsRule], source: &str, role_arn: &str) -> Option<&'r AwsRule> {
    rules.iter().find(|rule| {
        rule.assumed_role()
            .is_some_and(|role| role.source == source && role.role_arn == role_arn)
    })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsoRole {
    pub session: String,
    pub account_id: String,
    pub role_name: String,
}

#[derive(Clone, Debug)]
pub struct AwsRule {
    name: String,
    dummy: String,
    source: Source,
    services: Option<BTreeSet<String>>,
    regions: Option<BTreeSet<String>>,
    operations: Option<Vec<OperationPattern>>,
    eks_clusters: BTreeSet<String>,
    limits: Limits,
    switch: Switch,
    takes_over: Option<String>,
}

struct Filters<'a> {
    services: Option<&'a [String]>,
    regions: Option<&'a [String]>,
    operations: Option<&'a [String]>,
    eks_clusters: Option<&'a [String]>,
    limits: Limits,
    off_by_default: bool,
    takes_over: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OperationPattern {
    service: String,
    name: String,
    any_suffix: bool,
}

impl OperationPattern {
    fn parse(value: &str) -> Option<Self> {
        let (service, name) = value.split_once(':')?;
        let (name, any_suffix) = match name.strip_suffix('*') {
            Some(prefix) => (prefix, true),
            None => (name, false),
        };
        let service_ok = !service.is_empty()
            && service
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let name_ok =
            (any_suffix || !name.is_empty()) && name.bytes().all(|b| b.is_ascii_alphanumeric());
        (service_ok && name_ok).then(|| Self {
            service: service.to_string(),
            name: name.to_ascii_lowercase(),
            any_suffix,
        })
    }

    fn allows(&self, service: &str, operation: &str) -> bool {
        let operation = operation.to_ascii_lowercase();
        self.service == service
            && if self.any_suffix {
                operation.starts_with(&self.name)
            } else {
                operation == self.name
            }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AwsRuleError {
    #[error("aws_key name {0:?} must be non-empty and use only letters, digits, '.', '_' or '-'")]
    InvalidName(String),
    #[error("aws_key {0:?} is defined more than once")]
    DuplicateName(String),
    #[error(
        "aws_key {rule:?}: secret name {secret:?} must use only letters, digits, '.', '_' or '-'"
    )]
    InvalidSecretName { rule: String, secret: String },
    #[error(
        "aws_key {0:?}: dummy_access_key_id must be {MIN_DUMMY_LEN}..={MAX_DUMMY_LEN} characters of A-Z, a-z, 0-9, '-', '.', '_' or '~'"
    )]
    InvalidDummy(String),
    #[error(
        "aws_key {0:?}: dummy_access_key_id must not contain the prefixes reserved for issued OAuth tokens"
    )]
    ReservedDummy(String),
    #[error("aws_key {0:?} and {1:?} have dummies where one contains the other")]
    OverlappingDummies(String, String),
    #[error(
        "aws_key {rule:?}: {field} must list at least one lowercase name of letters, digits or '-'"
    )]
    InvalidFilter { rule: String, field: &'static str },
    #[error("aws_sso_role {rule:?}: no aws_sso_session is named {session:?}")]
    UnknownSession { rule: String, session: String },
    #[error("aws_sso_role {0:?}: account_id must be 12 digits")]
    InvalidAccount(String),
    #[error(
        "aws_sso_role {0:?}: role_name must be 1..=64 characters of letters, digits or '+=,.@_-'"
    )]
    InvalidRoleName(String),
    #[error(
        "aws_key {rule:?}: operation {value:?} must look like \"s3:GetObject\" or \"ec2:Describe*\" (lowercase service signing name, ':', letters and digits, optional trailing '*')"
    )]
    InvalidOperation { rule: String, value: String },
    #[error("aws_key {0:?}: operations must list at least one operation")]
    NoOperations(String),
    #[error(
        "aws_key {0:?}: eks_clusters must list at least one EKS cluster name (1..=100 letters, digits, '-' or '_', starting with a letter or digit)"
    )]
    InvalidEksClusters(String),
    #[error("aws_key {0:?}: limits must be positive")]
    ZeroLimit(String),
    #[error(
        "aws_assume_role {rule:?}: source {from:?} must be the name of an aws_key or aws_sso_role with its own dummy_access_key_id"
    )]
    UnknownSource { rule: String, from: String },
    #[error(
        "aws_assume_role {0:?}: role_arn must be an IAM role ARN such as arn:aws:iam::123456789012:role/Name"
    )]
    InvalidRoleArn(String),
    #[error(
        "aws_assume_role {0:?}: role_session_name must be 2..=64 characters of letters, digits or '+=,.@_-'"
    )]
    InvalidSessionName(String),
    #[error("aws_assume_role {0:?}: duration_seconds must be 900..=43200")]
    InvalidDuration(String),
    #[error("aws_assume_role {0:?} and {1:?} assume the same role from the same source")]
    DuplicateAssumedRole(String, String),
    #[error("aws rule {0:?} needs either dummy_access_key_id or takes_over, not both")]
    DummyOrTakeover(String),
    #[error(
        "aws rule {rule:?}: takes_over names {target:?}, which is not an aws_key or aws_sso_role with its own dummy_access_key_id"
    )]
    UnknownTakeover { rule: String, target: String },
    #[error("aws rule {0:?}: a rule with takes_over must also set off_by_default = true")]
    TakeoverNotOffByDefault(String),
    #[error(
        "aws rules {first:?} and {second:?} both take over {target:?}; a rule can be taken over by one rule only"
    )]
    TakenOverTwice {
        target: String,
        first: String,
        second: String,
    },
    #[error(transparent)]
    Session(#[from] SsoSessionError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeRefusal {
    Service,
    Region,
}

impl AwsRuleError {
    pub fn is_assume_role(&self) -> bool {
        matches!(
            self,
            AwsRuleError::UnknownSource { .. }
                | AwsRuleError::InvalidRoleArn(_)
                | AwsRuleError::InvalidSessionName(_)
                | AwsRuleError::InvalidDuration(_)
                | AwsRuleError::DuplicateAssumedRole(..)
        )
    }
}

impl AwsRule {
    pub fn from_specs(specs: &[AwsKeySpec]) -> Result<Vec<Self>, AwsRuleError> {
        Self::from_config(specs, &[], &[])
    }

    pub fn from_config(
        keys: &[AwsKeySpec],
        roles: &[AwsSsoRoleSpec],
        sessions: &[SsoSession],
    ) -> Result<Vec<Self>, AwsRuleError> {
        Self::from_sections(keys, roles, &[], sessions)
    }

    pub fn from_sections(
        keys: &[AwsKeySpec],
        roles: &[AwsSsoRoleSpec],
        assumed: &[AwsAssumeRoleSpec],
        sessions: &[SsoSession],
    ) -> Result<Vec<Self>, AwsRuleError> {
        let heads = keys
            .iter()
            .map(|spec| {
                Head::of(
                    &spec.name,
                    &spec.dummy_access_key_id,
                    &spec.takes_over,
                    spec.off_by_default,
                )
            })
            .chain(roles.iter().map(|spec| {
                Head::of(
                    &spec.name,
                    &spec.dummy_access_key_id,
                    &spec.takes_over,
                    spec.off_by_default,
                )
            }))
            .collect::<Vec<_>>();
        let dummies = resolve_dummies(&heads)?;
        let mut rules = keys
            .iter()
            .zip(&dummies)
            .map(|(spec, dummy)| Self::from_spec(spec, dummy))
            .chain(
                roles
                    .iter()
                    .zip(&dummies[keys.len()..])
                    .map(|(spec, dummy)| Self::from_role(spec, dummy, sessions)),
            )
            .collect::<Result<Vec<_>, _>>()?;
        let sources: Vec<&str> = rules
            .iter()
            .filter(|rule| rule.takes_over.is_none())
            .map(|rule| rule.name.as_str())
            .collect();
        let assumed = assumed
            .iter()
            .map(|spec| Self::from_assumed(spec, &sources))
            .collect::<Result<Vec<_>, _>>()?;
        rules.extend(assumed);
        let mut names = HashSet::new();
        for rule in &rules {
            if !names.insert(rule.name.as_str()) {
                return Err(AwsRuleError::DuplicateName(rule.name.clone()));
            }
        }
        let bases: Vec<&AwsRule> = rules
            .iter()
            .filter(|rule| rule.takes_over.is_none())
            .collect();
        for (i, a) in bases.iter().enumerate() {
            if let Some(b) = bases[i + 1..].iter().find(|b| overlaps(&a.dummy, &b.dummy)) {
                return Err(AwsRuleError::OverlappingDummies(
                    a.name.clone(),
                    b.name.clone(),
                ));
            }
        }
        for (i, a) in rules.iter().enumerate() {
            if let Some(role) = a.assumed_role()
                && let Some(b) = assumed_from(&rules[i + 1..], &role.source, &role.role_arn)
            {
                return Err(AwsRuleError::DuplicateAssumedRole(
                    a.name.clone(),
                    b.name.clone(),
                ));
            }
        }
        Ok(rules)
    }

    fn from_assumed(spec: &AwsAssumeRoleSpec, sources: &[&str]) -> Result<Self, AwsRuleError> {
        let name = spec.name.clone();
        if !is_identifier(&name) {
            return Err(AwsRuleError::InvalidName(name));
        }
        if !sources.contains(&spec.source.as_str()) {
            return Err(AwsRuleError::UnknownSource {
                rule: name,
                from: spec.source.clone(),
            });
        }
        if !is_role_arn(&spec.role_arn) {
            return Err(AwsRuleError::InvalidRoleArn(name));
        }
        let session_name = match &spec.role_session_name {
            Some(session_name) if is_session_name(session_name) => session_name.clone(),
            Some(_) => return Err(AwsRuleError::InvalidSessionName(name)),
            None => default_session_name(&name),
        };
        let duration = match spec.duration_seconds {
            Some(seconds) if ASSUME_DURATION_SECONDS.contains(&seconds) => {
                Duration::from_secs(seconds)
            }
            Some(_) => return Err(AwsRuleError::InvalidDuration(name)),
            None => DEFAULT_ASSUME_DURATION,
        };
        Self::build(
            name,
            &spec.dummy_access_key_id,
            Source::AssumeRole(AssumedRole {
                source: spec.source.clone(),
                role_arn: spec.role_arn.clone(),
                session_name,
                duration,
            }),
            Filters {
                services: spec.services.as_deref(),
                regions: spec.regions.as_deref(),
                operations: spec.operations.as_deref(),
                eks_clusters: spec.eks_clusters.as_deref(),
                limits: spec.limits,
                off_by_default: false,
                takes_over: None,
            },
        )
    }

    fn from_spec(spec: &AwsKeySpec, dummy: &str) -> Result<Self, AwsRuleError> {
        let name = spec.name.clone();
        if !is_identifier(&name) {
            return Err(AwsRuleError::InvalidName(name));
        }
        for secret in [&spec.access_key_id, &spec.secret_access_key] {
            if !is_identifier(secret) {
                return Err(AwsRuleError::InvalidSecretName {
                    rule: name,
                    secret: secret.clone(),
                });
            }
        }
        Self::build(
            name,
            dummy,
            Source::Static {
                access_key_id: spec.access_key_id.clone(),
                secret_access_key: spec.secret_access_key.clone(),
            },
            Filters {
                services: spec.services.as_deref(),
                regions: spec.regions.as_deref(),
                operations: spec.operations.as_deref(),
                eks_clusters: spec.eks_clusters.as_deref(),
                limits: spec.limits,
                off_by_default: spec.off_by_default,
                takes_over: spec.takes_over.clone(),
            },
        )
    }

    fn from_role(
        spec: &AwsSsoRoleSpec,
        dummy: &str,
        sessions: &[SsoSession],
    ) -> Result<Self, AwsRuleError> {
        let name = spec.name.clone();
        if !is_identifier(&name) {
            return Err(AwsRuleError::InvalidName(name));
        }
        if !sessions
            .iter()
            .any(|session| session.name() == spec.session)
        {
            return Err(AwsRuleError::UnknownSession {
                rule: name,
                session: spec.session.clone(),
            });
        }
        if spec.account_id.len() != 12 || !spec.account_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AwsRuleError::InvalidAccount(name));
        }
        let role_name_valid = (1..=64).contains(&spec.role_name.len())
            && spec
                .role_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b));
        if !role_name_valid {
            return Err(AwsRuleError::InvalidRoleName(name));
        }
        Self::build(
            name,
            dummy,
            Source::Sso(SsoRole {
                session: spec.session.clone(),
                account_id: spec.account_id.clone(),
                role_name: spec.role_name.clone(),
            }),
            Filters {
                services: spec.services.as_deref(),
                regions: spec.regions.as_deref(),
                operations: spec.operations.as_deref(),
                eks_clusters: spec.eks_clusters.as_deref(),
                limits: spec.limits,
                off_by_default: spec.off_by_default,
                takes_over: spec.takes_over.clone(),
            },
        )
    }

    fn build(
        name: String,
        dummy: &str,
        source: Source,
        filters: Filters<'_>,
    ) -> Result<Self, AwsRuleError> {
        if !is_valid_dummy(dummy) {
            return Err(AwsRuleError::InvalidDummy(name));
        }
        if ISSUED_PREFIXES.iter().any(|prefix| dummy.contains(prefix)) {
            return Err(AwsRuleError::ReservedDummy(name));
        }
        let services = filter(&name, "services", filters.services)?;
        let regions = filter(&name, "regions", filters.regions)?;
        let operations = operations(&name, filters.operations)?;
        let eks_clusters = eks_clusters(&name, filters.eks_clusters)?;
        let limits = filters.limits;
        if [limits.per_minute, limits.per_day, limits.concurrent].contains(&Some(0)) {
            return Err(AwsRuleError::ZeroLimit(name));
        }
        Ok(Self {
            switch: Switch {
                name: name.clone(),
                off_by_default: filters.off_by_default,
            },
            takes_over: filters.takes_over,
            name,
            dummy: dummy.to_string(),
            source,
            services,
            regions,
            operations,
            eks_clusters,
            limits,
        })
    }

    pub fn switch(&self) -> &Switch {
        &self.switch
    }

    pub fn takes_over(&self) -> Option<&str> {
        self.takes_over.as_deref()
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn eks_clusters(&self) -> &BTreeSet<String> {
        &self.eks_clusters
    }

    pub fn issues_eks_token(&self, cluster: &str) -> bool {
        self.eks_clusters.contains(cluster)
    }

    pub fn refuses_operation(&self, service: &str, candidates: &[String]) -> bool {
        let Some(patterns) = &self.operations else {
            return false;
        };
        candidates.is_empty()
            || candidates.iter().any(|candidate| {
                !patterns
                    .iter()
                    .any(|pattern| pattern.allows(service, candidate))
            })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn dummy(&self) -> &str {
        &self.dummy
    }

    pub fn source(&self) -> &Source {
        &self.source
    }

    pub fn assumed_role(&self) -> Option<&AssumedRole> {
        match &self.source {
            Source::AssumeRole(role) => Some(role),
            _ => None,
        }
    }

    pub fn refuses(&self, scope: &Scope) -> Option<ScopeRefusal> {
        if !reaches_service(
            self.services
                .as_ref()
                .map(|allowed| allowed.contains(&scope.service)),
            &scope.service,
        ) {
            return Some(ScopeRefusal::Service);
        }
        if self
            .regions
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&scope.region))
        {
            return Some(ScopeRefusal::Region);
        }
        None
    }
}

fn reaches_service(listed: Option<bool>, service: &str) -> bool {
    listed.unwrap_or_else(|| !CUSTOMER_HOSTED_SERVICES.contains(&service))
}

/// Operations whose responses carry a secret value other than AWS credentials (those are
/// refused outright). A rule may need them, but a person should confirm it does.
pub const SECRET_VALUE_OPERATIONS: [(&str, &str); 18] = [
    ("secretsmanager", "GetSecretValue"),
    ("secretsmanager", "BatchGetSecretValue"),
    ("ssm", "GetParameter"),
    ("ssm", "GetParameters"),
    ("ssm", "GetParametersByPath"),
    ("ssm", "GetParameterHistory"),
    ("ssm", "StartSession"),
    ("ssm", "ResumeSession"),
    ("ecs", "ExecuteCommand"),
    ("kms", "Decrypt"),
    ("kms", "GenerateDataKey"),
    ("kms", "GenerateDataKeyPair"),
    ("ecr", "GetAuthorizationToken"),
    ("ecr-public", "GetAuthorizationToken"),
    ("codeartifact", "GetAuthorizationToken"),
    ("redshift", "GetClusterCredentials"),
    ("redshift", "GetClusterCredentialsWithIAM"),
    ("redshift-serverless", "GetCredentials"),
];

/// The operations of [`SECRET_VALUE_OPERATIONS`] that a rule with these `services` and
/// `operations` lets through, as `<service>:<operation>`.
pub fn secret_value_reach(
    services: Option<&[String]>,
    operations: Option<&[String]>,
) -> Vec<String> {
    let patterns: Option<Vec<OperationPattern>> = operations.map(|values| {
        values
            .iter()
            .filter_map(|value| OperationPattern::parse(value))
            .collect()
    });
    SECRET_VALUE_OPERATIONS
        .into_iter()
        .filter(|(service, operation)| {
            reaches_service(
                services.map(|allowed| allowed.iter().any(|allowed| allowed == service)),
                service,
            ) && patterns.as_ref().is_none_or(|patterns| {
                patterns
                    .iter()
                    .any(|pattern| pattern.allows(service, operation))
            })
        })
        .map(|(service, operation)| format!("{service}:{operation}"))
        .collect()
}

pub fn customer_hosted_reach(services: Option<&[String]>) -> Vec<&'static str> {
    CUSTOMER_HOSTED_SERVICES
        .into_iter()
        .filter(|service| {
            reaches_service(
                services.map(|allowed| allowed.iter().any(|allowed| allowed == service)),
                service,
            )
        })
        .collect()
}

struct Head<'a> {
    name: &'a str,
    dummy: Option<&'a str>,
    takes_over: Option<&'a str>,
    off_by_default: bool,
}

impl<'a> Head<'a> {
    fn of(
        name: &'a str,
        dummy: &'a Option<String>,
        takes_over: &'a Option<String>,
        off_by_default: bool,
    ) -> Self {
        Self {
            name,
            dummy: dummy.as_deref(),
            takes_over: takes_over.as_deref(),
            off_by_default,
        }
    }
}

fn resolve_dummies(heads: &[Head<'_>]) -> Result<Vec<String>, AwsRuleError> {
    let mut taken: Vec<(&str, &str)> = Vec::new();
    heads
        .iter()
        .map(|head| match (head.dummy, head.takes_over) {
            (Some(dummy), None) => Ok(dummy.to_string()),
            (None, Some(target)) => {
                if !head.off_by_default {
                    return Err(AwsRuleError::TakeoverNotOffByDefault(head.name.to_string()));
                }
                let dummy = heads
                    .iter()
                    .find(|other| other.name == target && other.takes_over.is_none())
                    .and_then(|other| other.dummy)
                    .ok_or_else(|| AwsRuleError::UnknownTakeover {
                        rule: head.name.to_string(),
                        target: target.to_string(),
                    })?;
                if let Some((_, first)) = taken.iter().find(|(seen, _)| *seen == target) {
                    return Err(AwsRuleError::TakenOverTwice {
                        target: target.to_string(),
                        first: (*first).to_string(),
                        second: head.name.to_string(),
                    });
                }
                taken.push((target, head.name));
                Ok(dummy.to_string())
            }
            _ => Err(AwsRuleError::DummyOrTakeover(head.name.to_string())),
        })
        .collect()
}

pub fn overlaps(a: &str, b: &str) -> bool {
    a.contains(b) || b.contains(a)
}

fn operations(
    rule: &str,
    values: Option<&[String]>,
) -> Result<Option<Vec<OperationPattern>>, AwsRuleError> {
    let Some(values) = values else {
        return Ok(None);
    };
    if values.is_empty() {
        return Err(AwsRuleError::NoOperations(rule.to_string()));
    }
    values
        .iter()
        .map(|value| {
            OperationPattern::parse(value).ok_or_else(|| AwsRuleError::InvalidOperation {
                rule: rule.to_string(),
                value: value.clone(),
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn eks_clusters(rule: &str, values: Option<&[String]>) -> Result<BTreeSet<String>, AwsRuleError> {
    let Some(values) = values else {
        return Ok(BTreeSet::new());
    };
    if values.is_empty()
        || !values
            .iter()
            .all(|value| crate::eks::is_cluster_name(value))
    {
        return Err(AwsRuleError::InvalidEksClusters(rule.to_string()));
    }
    Ok(values.iter().cloned().collect())
}

fn filter(
    rule: &str,
    field: &'static str,
    values: Option<&[String]>,
) -> Result<Option<BTreeSet<String>>, AwsRuleError> {
    let Some(values) = values else {
        return Ok(None);
    };
    let valid = !values.is_empty()
        && values.iter().all(|value| {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !valid {
        return Err(AwsRuleError::InvalidFilter {
            rule: rule.to_string(),
            field,
        });
    }
    Ok(Some(values.iter().cloned().collect()))
}
