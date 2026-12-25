pub mod assume;
pub mod auth;
mod credential_operations;
pub mod eks;
pub mod hosts;
mod ledger;
pub mod operation;
pub mod policy;
pub mod refusal;
pub mod resign;
#[rustfmt::skip]
mod rest_operations;
pub mod rule;
mod service_endpoints;
pub mod sso;

use std::sync::Arc;
use std::time::{Instant, SystemTime};

use credshim_core::{Limiter, OverLimit, Permit, Switch, Switches};
use http::request::Parts;

pub use assume::{AssumeProvider, Assumed, AssumedUser};
pub use auth::{AuthError, Scope, SigV4Auth};
pub use hosts::{AWS_DOMAIN, BlockedHost, blocked, is_aws_host, is_passthrough_host};
pub use policy::{AssumeAnswer, Decision, Denial, Labels, Payload, Reason, Resign};
pub use resign::{AwsCredentials, CredentialsError, ResignError, Signer, resign};
pub use rule::{
    AssumedRole, AwsAssumeRoleSpec, AwsKeySpec, AwsRule, AwsRuleError, AwsSsoRoleSpec, Source,
    SsoRole,
};
pub use sso::{CredentialError, SsoOptions, SsoProvider, SsoSession, SsoSessionSpec};

pub const DEFAULT_MAX_BODY: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct Aws {
    rules: Vec<AwsRule>,
    signer: Signer,
    sso: Option<Arc<SsoProvider>>,
    assume: Option<Arc<AssumeProvider>>,
    max_body: usize,
    limiter: Arc<Limiter>,
    switches: Arc<Switches>,
}

impl Aws {
    pub fn new(rules: Vec<AwsRule>, signer: Signer) -> Self {
        Self {
            rules,
            signer,
            sso: None,
            assume: None,
            max_body: DEFAULT_MAX_BODY,
            limiter: Arc::default(),
            switches: Arc::default(),
        }
    }

    pub fn with_switches(mut self, switches: Arc<Switches>) -> Self {
        self.switches = switches;
        self
    }

    pub fn is_on(&self, rule: &AwsRule) -> bool {
        self.off_switch(rule).is_none()
    }

    pub fn off_switch<'a>(&'a self, rule: &'a AwsRule) -> Option<&'a Switch> {
        let source = rule.assumed_role().and_then(|role| {
            self.rules
                .iter()
                .find(|candidate| candidate.name() == role.source)
        });
        std::iter::once(rule)
            .chain(source)
            .map(AwsRule::switch)
            .find(|switch| !self.switches.allows(switch))
    }

    pub fn with_sso(mut self, sso: Arc<SsoProvider>) -> Self {
        self.sso = Some(sso);
        self
    }

    pub fn sso(&self) -> Option<&Arc<SsoProvider>> {
        self.sso.as_ref()
    }

    pub fn with_assume(mut self, assume: Arc<AssumeProvider>) -> Self {
        self.assume = Some(assume);
        self
    }

    pub fn with_limiter(mut self, limiter: Arc<Limiter>) -> Self {
        self.limiter = limiter;
        self
    }

    pub fn limiter(&self) -> Arc<Limiter> {
        self.limiter.clone()
    }

    pub async fn credentials(
        &self,
        rule: &AwsRule,
    ) -> Result<Arc<AwsCredentials>, CredentialError> {
        self.expiring_credentials(rule)
            .await
            .map(|(credentials, _)| credentials)
    }

    pub async fn expiring_credentials(
        &self,
        rule: &AwsRule,
    ) -> Result<(Arc<AwsCredentials>, Option<SystemTime>), CredentialError> {
        match rule.source() {
            Source::AssumeRole(_) => self
                .assumed(rule)
                .await
                .map(|assumed| (assumed.credentials, Some(assumed.expiration))),
            Source::Static { .. } | Source::Sso(_) => self.direct_credentials(rule).await,
        }
    }

    pub async fn assumed(&self, rule: &AwsRule) -> Result<Assumed, CredentialError> {
        let missing = || CredentialError::NotLoaded(rule.name().to_string());
        let role = rule.assumed_role().ok_or_else(missing)?;
        let assume = self.assume.as_ref().ok_or_else(missing)?;
        let source = self
            .rules
            .iter()
            .find(|candidate| candidate.name() == role.source)
            .ok_or_else(missing)?;
        assume
            .credentials(rule.name(), || async {
                self.direct_credentials(source)
                    .await
                    .map(|(credentials, _)| credentials)
            })
            .await
    }

    async fn direct_credentials(
        &self,
        rule: &AwsRule,
    ) -> Result<(Arc<AwsCredentials>, Option<SystemTime>), CredentialError> {
        let missing = || CredentialError::NotLoaded(rule.name().to_string());
        match rule.source() {
            Source::Static { .. } => self
                .signer
                .credentials(rule.name())
                .map(|credentials| (credentials, None))
                .ok_or_else(missing),
            Source::Sso(_) => self
                .sso
                .as_ref()
                .ok_or_else(missing)?
                .credentials(rule.name())
                .await
                .map(|(credentials, expiration)| (credentials, Some(expiration))),
            Source::AssumeRole(_) => Err(missing()),
        }
    }

    pub fn assumed_from(&self, source: &AwsRule, role_arn: &str) -> Option<&AwsRule> {
        rule::assumed_from(&self.rules, source.name(), role_arn)
    }

    pub fn admit(&self, rule: &AwsRule) -> Result<Permit, OverLimit> {
        self.limiter.admit(
            [(rule.name(), rule.limits())],
            Instant::now(),
            SystemTime::now(),
        )
    }

    pub fn with_max_body(mut self, max_body: usize) -> Self {
        self.max_body = max_body;
        self
    }

    pub fn rules(&self) -> &[AwsRule] {
        &self.rules
    }

    pub fn signer(&self) -> &Signer {
        &self.signer
    }

    pub fn max_body(&self) -> usize {
        self.max_body
    }

    pub fn rule_with_dummy(&self, dummy: &str) -> Option<&AwsRule> {
        self.rules
            .iter()
            .find(|rule| rule.takes_over().is_none() && rule.dummy() == dummy)
    }

    pub fn first_dummy_in(&self, parts: &Parts) -> Option<&str> {
        policy::base_in(&self.rules, parts).map(AwsRule::name)
    }

    pub fn needs_body(&self, host: &str, parts: &Parts) -> bool {
        policy::needs_body(&self.rules, host, parts)
    }

    pub fn decide(&self, host: &str, parts: &Parts, body: Option<&[u8]>) -> Decision<'_> {
        policy::decide_switched(&self.rules, host, parts, body, |rule| self.is_on(rule))
    }
}
