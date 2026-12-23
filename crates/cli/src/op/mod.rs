mod broker;
mod client;
mod import;
mod item;

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, bail, ensure};
use clap::{Subcommand, ValueEnum};
use credshim_core::{Limits, Switch};
use credshim_mitm::OpFieldRef;
use serde::Deserialize;

use crate::CONFIG_HELP;

pub use broker::{AuditLog, Broker};

pub const TOPIC: &str = "onepassword";
pub const REGISTER_TOPIC: &str = "onepassword#registering-an-item";
pub const IMPORT_TOPIC: &str = "onepassword#importing-the-values";
pub const LOG_TOPIC: &str = "onepassword#the-record";
pub const INGRESS: &str = "op";
const SCHEME: &str = "op://";
const SECRET_PREFIX: &str = "credshim-op-";
const IMPORTING_VARIABLE: &str = "CREDSHIM_OP_IMPORTING";
const PRIVATE_VAULTS: [&str; 2] = ["private", "personal"];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpItemSpec {
    pub name: String,
    pub item: String,
    pub fields: Option<Vec<String>>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub off_by_default: bool,
}

impl OpItemSpec {
    pub fn secret_name(&self) -> String {
        secret_name(&self.name)
    }

    fn switch(&self) -> Switch {
        Switch {
            name: self.name.clone(),
            off_by_default: self.off_by_default,
        }
    }

    fn reference(&self) -> anyhow::Result<ItemRef> {
        ItemRef::parse(&self.item)
    }
}

fn secret_name(name: &str) -> String {
    format!("{SECRET_PREFIX}{name}")
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ItemRef {
    vault: String,
    item: String,
}

impl ItemRef {
    fn parse(text: &str) -> anyhow::Result<Self> {
        match segments(text)?.as_slice() {
            [vault, item] => Ok(Self {
                vault: vault.clone(),
                item: item.clone(),
            }),
            _ => bail!("{text:?} must be op://<vault>/<item>, without a field"),
        }
    }
}

fn segments(text: &str) -> anyhow::Result<Vec<String>> {
    let rest = text
        .strip_prefix(SCHEME)
        .with_context(|| format!("{text:?} must start with {SCHEME}"))?;
    ensure!(
        !rest.contains('?'),
        "{text:?}: query parameters such as ?attribute=otp are not supported"
    );
    let segments: Vec<String> = rest.split('/').map(str::to_string).collect();
    ensure!(
        segments
            .iter()
            .all(|segment| !segment.trim().is_empty() && !segment.chars().any(char::is_control)),
        "{text:?} has an empty part or a control character"
    );
    Ok(segments)
}

fn field_ref(text: &str) -> OpFieldRef {
    match text.split_once('/') {
        Some((section, field)) => OpFieldRef {
            section: Some(section.to_string()),
            field: field.to_string(),
        },
        None => OpFieldRef {
            section: None,
            field: text.to_string(),
        },
    }
}

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn is_private_vault(name: &str) -> bool {
    PRIVATE_VAULTS.contains(&name.to_lowercase().as_str())
}

pub fn check_specs(specs: &[OpItemSpec]) -> anyhow::Result<()> {
    let mut names = BTreeSet::new();
    let mut items = BTreeSet::new();
    for spec in specs {
        let name = &spec.name;
        credshim_secrets::check_name(name).context("an [[op_item]] has an invalid name")?;
        ensure!(
            names.insert(name.as_str()),
            "two [[op_item]] have the name {name:?}"
        );
        let reference = spec
            .reference()
            .with_context(|| format!("op_item {name:?}: item is not valid"))?;
        ensure!(
            !is_private_vault(&reference.vault),
            "op_item {name:?}: items of the {} vault are never handed out; move the item to a shared vault",
            reference.vault
        );
        ensure!(
            items.insert(spec.item.to_lowercase()),
            "op_item {name:?}: another [[op_item]] has the item {:?}",
            spec.item
        );
        if let Some(fields) = &spec.fields {
            ensure!(
                !fields.is_empty() && fields.iter().all(|field| !field.trim().is_empty()),
                "op_item {name:?}: fields must list at least one field, none of them empty"
            );
        }
        ensure!(
            spec.limits.concurrent.is_none(),
            "op_item {name:?}: limits.concurrent does not apply to reads; use per_minute or per_day"
        );
        ensure!(
            ![spec.limits.per_minute, spec.limits.per_day].contains(&Some(0)),
            "op_item {name:?}: limits must be positive"
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Format {
    #[default]
    HumanReadable,
    Json,
}

#[derive(clap::Args)]
pub struct OpArgs {
    #[arg(
        long,
        global = true,
        value_name = "ACCOUNT",
        help = "Accepted for scripts written for 1Password's op; `import` passes it to op, the reads say that they do not use it"
    )]
    account: Option<String>,
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = Format::HumanReadable,
        help = "Output format"
    )]
    format: Format,
    #[command(subcommand)]
    command: OpCommand,
}

#[derive(Subcommand)]
enum OpCommand {
    #[command(about = "Print one field of a registered 1Password item, like `op read`")]
    Read {
        #[arg(
            value_name = "REFERENCE",
            help = "op://<vault>/<item>/[<section>/]<field>, by name or id"
        )]
        reference: String,
        #[arg(short = 'n', long, help = "Print no newline after the value")]
        no_newline: bool,
        #[arg(
            short = 'o',
            long,
            value_name = "FILE",
            help = "Write the value to this file instead of printing it"
        )]
        out_file: Option<PathBuf>,
        #[arg(
            long,
            value_name = "MODE",
            default_value = "0600",
            value_parser = client::parse_mode,
            help = "Mode of the file that --out-file creates"
        )]
        file_mode: u32,
        #[arg(short = 'f', long, help = "Replace the file if it exists")]
        force: bool,
    },
    #[command(about = "Get or list the registered 1Password items, like `op item`")]
    Item {
        #[command(subcommand)]
        command: ItemCommand,
    },
    #[command(about = "List the vaults of the registered items, like `op vault`")]
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    #[command(about = "Say that CredShim answers in place of 1Password")]
    Whoami,
    #[command(
        about = "Read registered items from 1Password and store their values (a person at a terminal, admin session, without sudo); again to refresh them"
    )]
    Import {
        #[arg(value_name = "NAME", help = "Names of the [[op_item]] to import")]
        names: Vec<String>,
        #[arg(
            long,
            conflicts_with = "names",
            help = "Import every [[op_item]] of the config"
        )]
        all: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "1Password's op command (default: the first op on PATH)"
        )]
        op: Option<PathBuf>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(about = "Remove the stored values of an item (as the service user)")]
    Remove {
        #[arg(value_name = "NAME", help = "Name of the [[op_item]]")]
        name: String,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Show who read which item and field, and what was refused (as the service user)"
    )]
    Log {
        #[arg(
            short = 'n',
            long,
            default_value_t = 50,
            help = "Entries to show, the newest last"
        )]
        lines: usize,
        #[arg(long, value_name = "NAME", help = "Only this [[op_item]]")]
        item: Option<String>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        hide = true,
        about = "Print what `import` has to read (run by `import`)"
    )]
    Plan {
        #[arg(value_name = "NAME", help = "Names of the [[op_item]] (default: all)")]
        names: Vec<String>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        hide = true,
        about = "Store what `import` read, from stdin (run by `import`)"
    )]
    Store {
        #[arg(value_name = "NAME", help = "Name of the [[op_item]]")]
        name: String,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(external_subcommand)]
    Other(Vec<String>),
}

#[derive(Subcommand)]
enum ItemCommand {
    #[command(about = "Show an item; its concealed values only with --reveal")]
    Get {
        #[arg(value_name = "ITEM", help = "Title or id of the item")]
        item: String,
        #[arg(long, value_name = "VAULT", help = "Name or id of the vault")]
        vault: Option<String>,
        #[arg(
            long,
            value_name = "FIELDS",
            value_delimiter = ',',
            help = "Only these fields, by label or id, separated by commas; label=<name> works too"
        )]
        fields: Vec<String>,
        #[arg(long, help = "Print concealed values and notes too")]
        reveal: bool,
    },
    #[command(about = "List the items that can be read; no values")]
    List {
        #[arg(long, value_name = "VAULT", help = "Only this vault, by name or id")]
        vault: Option<String>,
    },
    #[command(external_subcommand)]
    Other(Vec<String>),
}

#[derive(Subcommand)]
enum VaultCommand {
    #[command(about = "List the vaults that hold a registered item")]
    List,
    #[command(external_subcommand)]
    Other(Vec<String>),
}

pub async fn run(args: OpArgs) -> anyhow::Result<()> {
    let OpArgs {
        account,
        format,
        command,
    } = args;
    let reads = matches!(
        command,
        OpCommand::Read { .. } | OpCommand::Item { .. } | OpCommand::Vault { .. }
    );
    ensure!(
        !reads || std::env::var_os(IMPORTING_VARIABLE).is_none(),
        "this op is CredShim's stand-in, not 1Password's command; name the real one: credshim op import --op <FILE>"
    );
    if reads && account.is_some() {
        client::note("--account is not used: CredShim serves the items the admin registered")?;
    }
    match command {
        OpCommand::Read {
            reference,
            no_newline,
            out_file,
            file_mode,
            force,
        } => {
            client::read(&client::Read {
                reference: &reference,
                newline: !no_newline,
                out_file: out_file.as_deref(),
                mode: file_mode,
                force,
            })
            .await
        }
        OpCommand::Item {
            command:
                ItemCommand::Get {
                    item,
                    vault,
                    fields,
                    reveal,
                },
        } => client::get(item, vault, &fields, reveal, format).await,
        OpCommand::Item {
            command: ItemCommand::List { vault },
        } => client::list_items(vault.as_deref(), format).await,
        OpCommand::Vault {
            command: VaultCommand::List,
        } => client::list_vaults(format).await,
        OpCommand::Whoami => client::whoami(),
        OpCommand::Import {
            names,
            all,
            op,
            config,
        } => import::import(&names, all, op, account.as_deref(), config.as_deref()),
        OpCommand::Remove { name, config } => import::remove(&name, config.as_deref()),
        OpCommand::Log {
            lines,
            item,
            config,
        } => import::log(lines, item.as_deref(), config.as_deref()),
        OpCommand::Plan { names, config } => import::plan(&names, config.as_deref()),
        OpCommand::Store { name, config } => import::store(&name, config.as_deref()),
        OpCommand::Other(args) => Err(client::unsupported("", &args)),
        OpCommand::Item {
            command: ItemCommand::Other(args),
        } => Err(client::unsupported("item ", &args)),
        OpCommand::Vault {
            command: VaultCommand::Other(args),
        } => Err(client::unsupported("vault ", &args)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(text: &str) -> String {
        #[derive(Deserialize)]
        struct Items {
            op_item: Vec<OpItemSpec>,
        }
        let items: Items = toml::from_str(text).unwrap();
        check_specs(&items.op_item).map_or_else(|err| format!("{err:#}"), |()| String::new())
    }

    #[test]
    fn items_that_can_never_be_served_are_refused_in_the_config() {
        for (text, expected) in [
            ("item = \"op://Example/Deploy key\"", ""),
            ("item = \"op://Employee/Deploy key\"", ""),
            ("item = \"op://Private/x\"", "never handed out"),
            ("item = \"op://personal/x\"", "never handed out"),
            ("item = \"Example/x\"", "must start with op://"),
            ("item = \"op://Example/x/password\"", "without a field"),
            ("item = \"op://Example/\"", "empty part"),
            (
                "item = \"op://Example/x?attribute=otp\"",
                "query parameters",
            ),
            (
                "item = \"op://Example/x\"\nfields = []",
                "at least one field",
            ),
            (
                "item = \"op://Example/x\"\nlimits = { concurrent = 1 }",
                "does not apply to reads",
            ),
            (
                "item = \"op://Example/x\"\nlimits = { per_day = 0 }",
                "must be positive",
            ),
        ] {
            let found = problem(&format!("[[op_item]]\nname = \"a\"\n{text}\n"));
            assert!(
                if expected.is_empty() {
                    found.is_empty()
                } else {
                    found.contains(expected)
                },
                "{text}: {found}"
            );
        }
        assert!(
            problem(
                "[[op_item]]\nname = \"a\"\nitem = \"op://Example/x\"\n[[op_item]]\nname = \"b\"\nitem = \"op://example/X\"\n"
            )
            .contains("another [[op_item]]")
        );
    }
}
