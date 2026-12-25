use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::bail;

use credshim_aws::rule::{customer_hosted_reach, secret_value_reach};
use credshim_core::{DEFAULT_PORT, Limits};

use crate::changes::Marks;
use crate::config::{self, Config};
use crate::handoff::{Handoff, shell_word};
use crate::preset;
use crate::routing::RESTART_ONLY;
use crate::terminal::printable_lines;

pub const TOPIC: &str = "configuration#checking-a-draft";
const RULES_TOPIC: &str = "configuration#writing-rules";

pub const POLICY_TOPIC: &str = "configuration#reading-the-rules";

/// The rules of a config, for a developer user and its agents to read: where each real key may
/// go and what each rule allows, but no secret or dummy value.
pub fn policy(path: &Path) -> anyhow::Result<String> {
    let (config, _) = load(path)?;
    Ok(printable_lines(&format!(
        "The rules of {}. They name secrets but hold no secret or dummy value (credshim docs {POLICY_TOPIC}).\n\n{}",
        path.display(),
        destinations(&config, &Marks::load(&crate::changes::config_dir_of(path)))
    )))
}

pub fn check(path: &Path, handoff: &Handoff) -> anyhow::Result<String> {
    let (config, table) = load(path)?;
    let mut steps = vec![format!(
        "Check every destination above, then add it to the config (credshim docs {RULES_TOPIC})."
    )];
    steps.extend(apply_steps(&config, &table, handoff));
    Ok(printable_lines(&format!(
        "{} is a valid config.\n\
         Not checked here: whether its secrets are stored, the CA, and file permissions. `credshim run --check` checks them, and `service reload` runs it before it applies anything.\n\n\
         {}\n\
         To apply it, hand it to the admin: `credshim propose {}` keeps a copy in the proxy that cannot change, and the admin applies that copy with one command, `{}`, which asks for its new secrets and reloads (credshim docs {}).\n\n\
         Or a person with admin access applies it by hand:\n{}",
        path.display(),
        destinations(&config, &Marks::default()),
        shell_word(&path.display().to_string()),
        handoff.as_admin("review <id>"),
        crate::changes::PROPOSE_TOPIC,
        numbered(&steps)
    )))
}

fn load(path: &Path) -> anyhow::Result<(Config, toml::Table)> {
    let text = config::read(path)?;
    let (config, table) = config::parse(&text).map_err(|problem| problem.into_error(path))?;
    let problems = config.problems();
    if !problems.is_empty() {
        let mut listing = format!(
            "{} has {} problem{}",
            path.display(),
            problems.len(),
            if problems.len() == 1 { "" } else { "s" }
        );
        for (number, problem) in problems.iter().enumerate() {
            let _ = write!(
                listing,
                "\n  {}. {:#}\n     docs: credshim docs {}",
                number + 1,
                problem.error,
                problem.topic
            );
        }
        bail!(listing);
    }
    Ok((config, table))
}

/// One rule as `config check` and `config policy` list it, and as the dashboard shows it.
#[derive(Debug, serde::Serialize)]
pub struct PolicyEntry {
    pub kind: &'static str,
    pub name: String,
    pub summary: String,
    pub details: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aws: Option<AwsScope>,
}

/// What an AWS rule allows, as the config lists it (`None` is all).
#[derive(Debug, serde::Serialize)]
pub struct AwsScope {
    pub services: Option<Vec<String>>,
    pub regions: Option<Vec<String>>,
    pub operations: Option<Vec<String>>,
}

impl AwsScope {
    fn of(
        services: Option<&[String]>,
        regions: Option<&[String]>,
        operations: Option<&[String]>,
    ) -> Self {
        Self {
            services: services.map(<[String]>::to_vec),
            regions: regions.map(<[String]>::to_vec),
            operations: operations.map(<[String]>::to_vec),
        }
    }
}

struct Entries(Vec<PolicyEntry>);

impl Entries {
    /// Adds an entry; `details` holds lines written by the helpers below, each indented by six
    /// spaces.
    fn push(
        &mut self,
        kind: &'static str,
        name: &str,
        summary: String,
        details: &str,
        aws: Option<AwsScope>,
    ) {
        self.0.push(PolicyEntry {
            kind,
            name: name.to_string(),
            summary,
            details: details
                .lines()
                .map(|line| line.trim_start().to_string())
                .collect(),
            aws,
        });
    }
}

pub fn destinations(config: &Config, marks: &Marks) -> String {
    let mut out = String::from("Where it lets each real key go:\n");
    let entries = policy_entries(config, marks);
    for entry in &entries {
        let _ = writeln!(out, "  {} {:?}: {}", entry.kind, entry.name, entry.summary);
        for detail in &entry.details {
            let _ = writeln!(out, "      {detail}");
        }
    }
    if entries.is_empty() {
        out.push_str("  nowhere: it names no rules\n");
    }
    out
}

/// The rules of a config as JSON, for the dashboard: no secret or dummy value.
pub fn policy_json(config: &Config, marks: &Marks) -> serde_json::Value {
    serde_json::to_value(policy_entries(config, marks)).unwrap_or_default()
}

pub fn policy_entries(config: &Config, marks: &Marks) -> Vec<PolicyEntry> {
    let mut entries = Entries(Vec::new());
    for rule in &config.rules {
        let target = format!(
            "{}:{}{}",
            rule.host,
            rule.port.unwrap_or(DEFAULT_PORT),
            rule.path_prefix.as_deref().unwrap_or_default()
        );
        let summary = format!(
            "secret {} -> https://{target}{}",
            rule.secret,
            origin(preset::preset_for_host(&rule.host), "host")
        );
        let mut out = String::new();
        for host in &rule.extra_hosts {
            let _ = writeln!(
                out,
                "      also -> https://{host}:{}{}{}",
                rule.port.unwrap_or(DEFAULT_PORT),
                rule.path_prefix.as_deref().unwrap_or_default(),
                origin(preset::preset_for_host(host), "host")
            );
        }
        let _ = writeln!(
            out,
            "      methods: {}; paths: {}; limits: {}",
            listed(rule.allow_methods.as_deref()),
            listed(rule.allow_paths.as_deref()),
            limits(&rule.limits)
        );
        let path = rule.inject.path.as_deref().unwrap_or_default();
        if let Some(field) = &rule.inject.form {
            let _ = writeln!(
                out,
                "      replaced only as the whole value of form field {field:?} in a POST to {path} (application/x-www-form-urlencoded)"
            );
        }
        if let Some(pointer) = &rule.inject.json {
            let _ = writeln!(
                out,
                "      replaced only as the whole value of JSON field {pointer:?} in a POST to {path} (application/json)"
            );
        }
        if rule.without_dummy {
            let _ = writeln!(
                out,
                "      attached without a dummy to each request to it that lacks the credential  !! every process that uses the proxy, and every page open in a browser that uses it, is signed in: confirm the rule needs it"
            );
        }
        switch(&mut out, rule.off_by_default, None);
        added(&mut out, marks, &rule.name, &rule.secret);
        entries.push("rule", &rule.name, summary, &out, None);
    }
    for key in &config.aws_keys {
        let summary = format!(
            "secrets {} and {} -> {}",
            key.access_key_id,
            key.secret_access_key,
            aws_reach(key.services.as_deref())
        );
        let mut out = String::new();
        aws_scope(
            &mut out,
            key.services.as_deref(),
            key.regions.as_deref(),
            key.operations.as_deref(),
            &key.limits,
        );
        eks_tokens(&mut out, key.eks_clusters.as_deref());
        switch(&mut out, key.off_by_default, key.takes_over.as_deref());
        let scope = AwsScope::of(
            key.services.as_deref(),
            key.regions.as_deref(),
            key.operations.as_deref(),
        );
        entries.push("aws_key", &key.name, summary, &out, Some(scope));
    }
    for session in &config.aws_sso_sessions {
        let summary = format!(
            "a person logs in at {} ({})",
            session.start_url, session.region
        );
        entries.push("aws_sso_session", &session.name, summary, "", None);
    }
    for role in &config.aws_sso_roles {
        let summary = format!(
            "role {} in account {} through session {:?} -> {}",
            role.role_name,
            role.account_id,
            role.session,
            aws_reach(role.services.as_deref())
        );
        let mut out = String::new();
        aws_scope(
            &mut out,
            role.services.as_deref(),
            role.regions.as_deref(),
            role.operations.as_deref(),
            &role.limits,
        );
        eks_tokens(&mut out, role.eks_clusters.as_deref());
        switch(&mut out, role.off_by_default, role.takes_over.as_deref());
        let scope = AwsScope::of(
            role.services.as_deref(),
            role.regions.as_deref(),
            role.operations.as_deref(),
        );
        entries.push("aws_sso_role", &role.name, summary, &out, Some(scope));
    }
    for role in &config.aws_assume_roles {
        let summary = format!(
            "role {} assumed with the credentials of {:?} -> {}",
            role.role_arn,
            role.source,
            aws_reach(role.services.as_deref())
        );
        let mut out = String::new();
        aws_scope(
            &mut out,
            role.services.as_deref(),
            role.regions.as_deref(),
            role.operations.as_deref(),
            &role.limits,
        );
        eks_tokens(&mut out, role.eks_clusters.as_deref());
        let scope = AwsScope::of(
            role.services.as_deref(),
            role.regions.as_deref(),
            role.operations.as_deref(),
        );
        entries.push("aws_assume_role", &role.name, summary, &out, Some(scope));
    }
    for key in &config.ssh_keys {
        let summary = format!(
            "secret {} -> SSH as {} to servers with host key {}{}",
            key.secret,
            key.users.join(", "),
            key.host_keys.join(", "),
            origin(preset::preset_for_host_keys(&key.host_keys), "host keys")
        );
        let mut out = String::new();
        switch(&mut out, key.off_by_default, None);
        entries.push("ssh_key", &key.name, summary, &out, None);
    }
    for provider in &config.oauth {
        let (refresh, revoke_receives) = if provider.client_secret.is_some() {
            (
                "client secret and refresh tokens",
                "client secret, access and refresh tokens",
            )
        } else {
            ("refresh tokens", "access and refresh tokens")
        };
        let summary = format!(
            "{refresh} -> {}{}",
            provider.token_endpoint,
            origin(endpoint_preset(&provider.token_endpoint), "host")
        );
        let mut out = String::new();
        if let Some(revoke) = &provider.revoke_endpoint {
            let _ = writeln!(
                out,
                "      revoke: {revoke_receives} -> {revoke}{}",
                origin(endpoint_preset(revoke), "host")
            );
        }
        if provider.resource_hosts.is_empty() {
            let _ = writeln!(out, "      access tokens: no resource hosts");
        }
        for host in &provider.resource_hosts {
            let _ = writeln!(
                out,
                "      access tokens -> https://{host}:{DEFAULT_PORT}{}",
                origin(preset::preset_for_host(host), "host")
            );
        }
        switch(&mut out, provider.off_by_default, None);
        entries.push("oauth", &provider.name, summary, &out, None);
    }
    for item in &config.op_items {
        let summary = format!("1Password item {} -> the client", item.item);
        let mut out = format!(
            "      fields: {}; limits: {}  !! the values themselves reach agents, and nothing limits where they go from there: confirm that a [[rule]] with a dummy cannot do\n",
            listed(item.fields.as_deref()),
            limits(&item.limits)
        );
        switch(&mut out, item.off_by_default, None);
        entries.push("op_item", &item.name, summary, &out, None);
    }
    entries.0
}

fn origin(preset: Option<&str>, what: &str) -> String {
    match preset {
        Some(name) => format!("  ({name} preset {what})"),
        None => format!("  !! {what} not from a preset: confirm with the service"),
    }
}

fn endpoint_preset(url: &str) -> Option<&'static str> {
    preset::preset_for_host(&credshim_oauth::endpoint_host(url)?)
}

fn aws_reach(services: Option<&[String]>) -> String {
    let customer_hosted = customer_hosted_reach(services);
    if customer_hosted.is_empty() {
        "AWS endpoints only".to_string()
    } else {
        format!(
            "AWS endpoints, including {} in any AWS account  !! whoever runs such an endpoint gets the request: confirm the rule needs it",
            customer_hosted.join(", ")
        )
    }
}

fn listed(values: Option<&[String]>) -> String {
    values.map_or_else(|| "all".to_string(), |values| values.join(", "))
}

fn limits(limits: &Limits) -> String {
    let set: Vec<String> = [
        ("per_minute", limits.per_minute),
        ("per_day", limits.per_day),
        ("concurrent", limits.concurrent),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.map(|value| format!("{name} {value}")))
    .collect();
    if set.is_empty() {
        "none".to_string()
    } else {
        set.join(", ")
    }
}

fn added(out: &mut String, marks: &Marks, name: &str, secret: &str) {
    let Some(mark) = marks.get(name) else {
        return;
    };
    let _ = writeln!(
        out,
        "      added by uid {} with `credshim add {}` at {}",
        mark.by,
        mark.preset,
        crate::changes::rfc3339(mark.at)
    );
    if mark.imported {
        let _ = writeln!(
            out,
            "      its key came from a file the developer user could read  !! replace it with a new key: {}",
            Handoff::current().as_service(&format!("secret set {}", shell_word(secret)), None)
        );
    }
}

fn switch(out: &mut String, off_by_default: bool, takes_over: Option<&str>) {
    if let Some(target) = takes_over {
        let _ = writeln!(
            out,
            "      takes over the dummy of {target:?} while it is on  !! requests with that dummy are signed with this one instead: confirm it should"
        );
    }
    if off_by_default {
        let _ = writeln!(
            out,
            "      off by default: only the admin's `enable` turns it on, for at most 24h"
        );
    }
}

fn eks_tokens(out: &mut String, clusters: Option<&[String]>) {
    let Some(clusters) = clusters else {
        return;
    };
    let _ = writeln!(
        out,
        "      EKS tokens for clusters {} -> the client  !! the token works without the proxy for up to 15 minutes: confirm the rule needs it",
        clusters.join(", ")
    );
}

fn aws_scope(
    out: &mut String,
    services: Option<&[String]>,
    regions: Option<&[String]>,
    operations: Option<&[String]>,
    limits_spec: &Limits,
) {
    let _ = writeln!(
        out,
        "      services: {}; regions: {}; operations: {}; limits: {}",
        listed(services),
        listed(regions),
        listed(operations),
        limits(limits_spec)
    );
    let secret_values = secret_value_reach(services, operations);
    if !secret_values.is_empty() {
        let _ = writeln!(
            out,
            "      returns secret values through {}  !! the response carries the value to the client: confirm the rule needs it",
            secret_values.join(", ")
        );
    }
}

pub fn apply_steps(config: &Config, table: &toml::Table, handoff: &Handoff) -> Vec<String> {
    let mut steps = Vec::new();
    let secrets: BTreeSet<&str> = config
        .rules
        .iter()
        .map(|rule| rule.secret.as_str())
        .chain(
            config
                .aws_keys
                .iter()
                .flat_map(|key| [key.access_key_id.as_str(), key.secret_access_key.as_str()]),
        )
        .chain(
            config
                .oauth
                .iter()
                .filter_map(|provider| provider.client_secret_name()),
        )
        .collect();
    let ssh_keys: BTreeSet<&str> = config
        .ssh_keys
        .iter()
        .map(|key| key.secret.as_str())
        .collect();
    if !secrets.is_empty() || !ssh_keys.is_empty() {
        let mut step = String::from(
            "Store each secret it names that is not stored yet, typing the value at a terminal:",
        );
        for name in secrets {
            let command = handoff.as_service(&format!("secret set {}", shell_word(name)), None);
            let _ = write!(step, "\n  {command}");
        }
        for name in ssh_keys {
            let command = handoff.as_service(&format!("ssh keygen {}", shell_word(name)), None);
            let _ = write!(
                step,
                "\n  {command}    (generates a key; `secret set {name}` imports an existing one)"
            );
        }
        steps.push(step);
    }
    if !config.aws_sso_sessions.is_empty() {
        let mut step = String::from("Log in to each AWS SSO session with a browser:");
        for session in &config.aws_sso_sessions {
            let command = handoff.as_service(
                &format!("aws sso login {}", shell_word(&session.name)),
                None,
            );
            let _ = write!(step, "\n  {command}");
        }
        steps.push(step);
    }
    let mut apply = format!("Apply it: {}", handoff.reload());
    if let Some(note) = restart_note(table, handoff) {
        let _ = write!(apply, "\n  {note}");
    }
    steps.push(apply);
    if !config.op_items.is_empty() {
        let names: Vec<String> = config
            .op_items
            .iter()
            .map(|item| shell_word(&item.name))
            .collect();
        steps.push(format!(
            "Import the values from 1Password, in an admin session and without sudo:\n  {}",
            handoff.as_person(&format!("op import {}", names.join(" ")))
        ));
    }
    steps
}

pub fn numbered(steps: &[String]) -> String {
    let mut out = String::new();
    for (number, step) in steps.iter().enumerate() {
        let mut lines = step.lines();
        let _ = writeln!(
            out,
            "  {}. {}",
            number + 1,
            lines.next().unwrap_or_default()
        );
        for line in lines {
            let _ = writeln!(out, "   {line}");
        }
    }
    out
}

pub fn restart_note(table: &toml::Table, handoff: &Handoff) -> Option<String> {
    let sections: Vec<&str> = RESTART_ONLY
        .into_iter()
        .filter(|section| table.contains_key(*section))
        .collect();
    (!sections.is_empty()).then(|| {
        format!(
            "These sections apply only after a restart ({}): {}",
            handoff.restart(),
            sections.join(", ")
        )
    })
}
