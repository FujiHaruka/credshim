mod browser;
mod changes;
mod config;
mod dashboard;
mod docs;
mod doctor;
mod draft;
mod eks;
mod env;
mod handoff;
mod harden;
mod ini;
mod leftovers;
mod op;
mod preset;
mod request;
mod review;
mod routing;
mod service;
mod switches;
mod tail;
mod terminal;

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{IsTerminal, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use anyhow::{Context, bail};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use credshim_aws::sso::{DEFAULT_NTFY_SERVER, LoginRequests, Ntfy};
use credshim_aws::{
    AssumeProvider, Aws, AwsCredentials, Signer, SsoOptions, SsoProvider, SsoSession,
};
use credshim_core::{BaseUrls, Rule, RuleSet, ScrubSource, Secrets};
use credshim_mitm::{
    AUDIT_TARGET, CertificateAuthority, Details, Guide, Proxy, ProxyConfig, Reloader, Stats,
    Switchboard, Upstream, UpstreamTransport,
};
use credshim_oauth::{DEFAULT_MAX_BODY, OAuth, Provider, Vault};
use credshim_secrets::SecretStore;
use credshim_ssh::{Agent, SigningKey, SshRule};
use routing::Sources;
use secrecy::SecretString;
use tracing_subscriber::filter::{EnvFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, fmt};

const VAULT_KEY_SECRET: &str = "credshim-oauth-vault-key";

#[derive(Parser)]
#[command(
    name = "credshim",
    version,
    about = "Credential-injecting proxy for local development"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Run the proxy (as the service user in the recommended setup)")]
    Run {
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
        #[arg(long, help = "Address to listen on, instead of [listen] addr")]
        listen: Option<SocketAddr>,
        #[arg(
            long,
            conflicts_with = "listen",
            help = "Check that the config, the CA and every secret the rules name load, then exit"
        )]
        check: bool,
    },
    #[command(about = "Create the development CA or write a trust bundle")]
    Ca {
        #[command(subcommand)]
        command: CaCommand,
    },
    #[command(about = "Store real secrets (a person at a terminal) or list their names")]
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    #[command(about = "Show the running proxy's counters for each rule")]
    Status {
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Turn a rule on for a while (admin): one that is off by default, or one someone turned off"
    )]
    Enable {
        #[arg(help = "Name of the rule, aws_key, aws_sso_role, ssh_key or oauth provider")]
        name: String,
        #[arg(
            long = "for",
            value_name = "DURATION",
            value_parser = switches::parse_duration,
            help = "How long it stays on, such as 30m or 2h (at most 24h); needed for a rule that is off by default"
        )]
        duration: Option<std::time::Duration>,
        #[arg(long, value_name = "TEXT", help = "Why, for the audit log")]
        reason: Option<String>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Turn a rule off for a while, or end an enable early (anyone; it can only take access away)"
    )]
    Disable {
        #[arg(help = "Name of the rule, aws_key, aws_sso_role, ssh_key or oauth provider")]
        name: String,
        #[arg(
            long = "for",
            value_name = "DURATION",
            value_parser = switches::parse_duration,
            help = "How long it stays off, such as 2h or 1d (at most 30d); needed for a rule that is on by default"
        )]
        duration: Option<std::time::Duration>,
        #[arg(long, value_name = "TEXT", help = "Why, for the audit log")]
        reason: Option<String>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(about = "Show which rules are on and off, and until when")]
    Switches {
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Add a rule from a preset with a new key, without the admin (developer user); it is in use at once"
    )]
    Add {
        #[arg(value_parser = clap::builder::PossibleValuesParser::new(
            preset::PRESETS.iter().map(|preset| preset.name)
        ))]
        preset: String,
        #[arg(
            long,
            value_name = "NAME",
            help = "Name of the rule and its secret (default: the preset's); it must be new"
        )]
        name: Option<String>,
        #[arg(
            long = "from-env-file",
            value_name = "FILE",
            help = "Take the key from this .env file instead of the terminal, mark it as seen, and put the dummy in its place"
        )]
        from: Option<PathBuf>,
        #[arg(
            long,
            value_name = "VARIABLE",
            requires = "from",
            help = "Variable that holds the key in the file (default: the preset's, such as OPENAI_API_KEY)"
        )]
        var: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "View socket of the proxy, instead of $CREDSHIM_VIEW_SOCKET or [view] socket"
        )]
        socket: Option<PathBuf>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Hand a config change to the admin for review (developer user and agents); the proxy keeps a copy that cannot change"
    )]
    Propose {
        #[arg(
            value_name = "FILE",
            help = "Draft with the sections to add, or to replace by name: [[rule]], [[oauth]], [[ssh_key]] and the AWS ones"
        )]
        file: PathBuf,
        #[arg(long, value_name = "TEXT", help = "Why, for the admin")]
        note: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "View socket of the proxy, instead of $CREDSHIM_VIEW_SOCKET or [view] socket"
        )]
        socket: Option<PathBuf>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "List the proposals, or show one and apply it: asks for its new secrets, writes the config and reloads (admin, with sudo)"
    )]
    Review {
        #[arg(
            value_name = "ID",
            help = "Proposal to show and apply (default: list them)"
        )]
        id: Option<String>,
        #[arg(long, requires = "id", help = "Drop the proposal without applying it")]
        reject: bool,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(about = "Print a ready-made rule to add to the config; the next steps go to stderr")]
    Preset {
        #[arg(value_parser = clap::builder::PossibleValuesParser::new(
            preset::names()
        ))]
        name: String,
    },
    #[command(
        about = "Check a config file, such as a draft, or print its rules, without the secrets or the CA"
    )]
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    #[command(about = "Print the shell variables that send a process through the proxy")]
    Env {
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
        #[arg(
            long,
            value_name = "FILE",
            help = "CA certificate to point to (default: the one in the CA directory)"
        )]
        ca_cert: Option<PathBuf>,
        #[arg(
            long,
            value_name = "FILE",
            help = "Trust bundle to point to (default: the one in the CA directory)"
        )]
        bundle: Option<PathBuf>,
        #[arg(
            long,
            conflicts_with_all = ["ca_cert", "bundle"],
            help = "Print the variables that carry the dummy keys instead"
        )]
        keys: bool,
    },
    #[command(about = "Check that this shell goes through the proxy and trusts its CA")]
    Doctor {
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
        #[arg(
            long,
            help = "Proxy address (default: from HTTPS_PROXY, then from the config)"
        )]
        proxy: Option<SocketAddr>,
        #[arg(
            long,
            value_name = "FILE",
            help = "CA certificate (default: NODE_EXTRA_CA_CERTS, then the config's CA directory)"
        )]
        ca_cert: Option<PathBuf>,
        #[arg(
            long,
            help = "Print one-liners that run the same check from each language, then exit"
        )]
        snippets: bool,
        #[arg(
            long,
            help = "Skip the checks that run python, node, go and the aws CLI"
        )]
        no_runtimes: bool,
        #[arg(long, help = "Print the whole output of every check that did not pass")]
        verbose: bool,
    },
    #[command(about = "Read this version's documentation, built into the binary")]
    Docs {
        #[arg(
            value_name = "PAGE[#SECTION]",
            help = "Page to read, optionally one section of it (default: list the pages)"
        )]
        topic: Option<String>,
        #[arg(long, help = "List the page's sections instead")]
        toc: bool,
        #[arg(long, value_enum, help = "Language (default: from LANG)")]
        lang: Option<docs::Lang>,
    },
    #[command(
        about = "Open a page on 127.0.0.1 that shows refusals, the audit log, the rules and the switches (developer user)"
    )]
    Dashboard {
        #[arg(
            long,
            value_name = "PATH",
            help = "View socket of the proxy, instead of $CREDSHIM_VIEW_SOCKET or [view] socket"
        )]
        socket: Option<PathBuf>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
        #[arg(
            long,
            default_value_t = 0,
            help = "Port on 127.0.0.1 to listen on (default: any free port)"
        )]
        port: u16,
        #[arg(long, help = "Print the link instead of opening a browser")]
        no_open: bool,
    },
    #[command(about = "Show the audit log, or the entry of one request")]
    Tail {
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
        #[arg(
            short = 'n',
            long,
            default_value_t = 10,
            help = "Entries to show before following"
        )]
        lines: usize,
        #[arg(long, help = "Exit after showing them instead of following")]
        no_follow: bool,
        #[arg(
            long,
            value_name = "REQUEST_ID",
            conflicts_with_all = ["lines", "no_follow"],
            help = "Show the entry of the request with this credshim-request-id"
        )]
        id: Option<String>,
    },
    #[command(
        about = "Check, as the developer user, that the recommended setup keeps the real keys out of reach"
    )]
    Verify {
        #[arg(long, help = "Print the check script instead of running it")]
        print: bool,
    },
    #[command(about = "Install, reload or upgrade the system service (admin, with sudo)")]
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    #[command(about = "Manage the keys of the SSH agent")]
    Ssh {
        #[command(subcommand)]
        command: SshCommand,
    },
    #[command(about = "Log in to AWS IAM Identity Center, or get an EKS cluster token")]
    Aws {
        #[command(subcommand)]
        command: AwsCommand,
    },
    #[command(
        about = "Read registered 1Password items with a record of each read, in place of 1Password's op"
    )]
    Op(op::OpArgs),
    #[command(about = "Set up the ntfy topic that carries AWS SSO login requests to a phone")]
    Ntfy {
        #[command(subcommand)]
        command: NtfyCommand,
    },
}

#[derive(Subcommand)]
enum NtfyCommand {
    #[command(
        about = "Make a new random topic, store it in the secret store and print it once to subscribe to on a phone (a person at a terminal, admin session)"
    )]
    Topic {
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
}

const CONFIG_HELP: &str = "Config file (default: the service's, or ~/.config/credshim/config.toml)";

#[derive(Subcommand)]
enum ConfigCommand {
    #[command(
        about = "Check a config file without reading the secret store, the CA or file permissions, and print the commands that apply it"
    )]
    Check {
        #[arg(
            value_name = "FILE",
            help = "Config file to check; a draft with only the new sections works"
        )]
        file: PathBuf,
    },
    #[command(
        about = "Print the rules of a config without any secret or dummy value: where each real key may go and what each rule allows"
    )]
    Policy {
        #[arg(value_name = "FILE", help = "Config file to summarize")]
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum AwsCommand {
    #[command(about = "Log in to or out of an IAM Identity Center session")]
    Sso {
        #[command(subcommand)]
        command: SsoCommand,
    },
    #[command(about = "Get Amazon EKS cluster tokens from the proxy")]
    Eks {
        #[command(subcommand)]
        command: EksCommand,
    },
}

#[derive(Subcommand)]
enum EksCommand {
    #[command(
        about = "Print an ExecCredential with a cluster token, like `aws eks get-token` (for kubectl and Terraform)"
    )]
    GetToken {
        #[arg(
            long,
            value_name = "NAME",
            help = "EKS cluster name; the AWS rule must list it in eks_clusters"
        )]
        cluster_name: String,
        #[arg(
            long,
            value_name = "REGION",
            help = "Region of the cluster (default: AWS_REGION, AWS_DEFAULT_REGION, or the profile's region)"
        )]
        region: Option<String>,
        #[arg(
            long,
            value_name = "PROFILE",
            help = "AWS profile whose dummy access key picks the rule (default: AWS_ACCESS_KEY_ID, then AWS_PROFILE)"
        )]
        profile: Option<String>,
        #[arg(
            long,
            value_name = "ARN",
            help = "IAM role to get the token as; it must be the role_arn of an [[aws_assume_role]] whose source is the rule the dummy access key picks"
        )]
        role_arn: Option<String>,
        #[arg(
            long,
            value_name = "FORMAT",
            value_parser = ["json"],
            help = "Output format; only json, accepted for kubeconfigs written by `aws eks update-kubeconfig`"
        )]
        output: Option<String>,
    },
}

#[derive(Subcommand)]
enum SsoCommand {
    #[command(about = "Log in with a browser (a person at a terminal)")]
    Login {
        #[arg(help = "Name of the [[aws_sso_session]]")]
        session: String,
        #[arg(
            long,
            help = "Approve a code in any browser, such as on another computer or a phone, instead of a browser on this computer"
        )]
        use_device_code: bool,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(
        about = "Ask the proxy for a login (developer user and agents); a person allows it on their phone from the ntfy notification"
    )]
    Request {
        #[arg(help = "Name of the [[aws_sso_session]]")]
        session: String,
        #[arg(
            long,
            help = "Wait until the login is allowed, fails or expires (at most about 10 minutes)"
        )]
        wait: bool,
        #[arg(
            long,
            value_name = "PATH",
            help = "View socket of the proxy, instead of $CREDSHIM_VIEW_SOCKET or [view] socket"
        )]
        socket: Option<PathBuf>,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(about = "Log out and remove the stored login")]
    Logout {
        #[arg(help = "Name of the [[aws_sso_session]]")]
        session: String,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SshCommand {
    #[command(about = "Generate a key in the secret store and print its public key")]
    Keygen {
        #[arg(help = "Secret name to store the private key under")]
        name: String,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ServiceCommand {
    #[command(about = "Install the service with its own user, or restart it to apply settings")]
    Install {
        #[arg(long, help = "Print the setup script instead of running it")]
        print: bool,
        #[arg(long, help = "Replace the installed binary with this one")]
        upgrade: bool,
        #[arg(
            long,
            value_name = "NAME",
            help = "Developer user allowed to use the SSH agent (default: SUDO_USER)"
        )]
        user: Option<String>,
    },
    #[command(
        about = "Apply a changed config; it is checked first, and on failure nothing changes"
    )]
    Reload {
        #[arg(long, help = "Print the reload script instead of running it")]
        print: bool,
    },
    #[command(about = "Download a release, replace the installed binary and restart the service")]
    Upgrade {
        #[arg(value_name = "VERSION", help = "Release to install (default: latest)")]
        version: Option<String>,
        #[arg(long, help = "Print the upgrade script instead of running it")]
        print: bool,
    },
}

#[derive(Subcommand)]
enum CaCommand {
    #[command(about = "Create the development CA")]
    Init {
        #[arg(
            long,
            value_name = "DIR",
            help = "CA directory (default: ca/ in the config directory)"
        )]
        dir: Option<PathBuf>,
    },
    #[command(about = "Write the OS trust store plus the development CA as one PEM bundle")]
    Bundle {
        #[arg(
            long,
            value_name = "DIR",
            help = "CA directory (default: ca/ in the config directory)"
        )]
        dir: Option<PathBuf>,
        #[arg(long, value_name = "FILE", help = "File to write (default: stdout)")]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SecretCommand {
    #[command(about = "Store a real secret, typed by a person at a terminal (never piped)")]
    Set {
        #[arg(help = "Secret name, as the rules name it")]
        name: String,
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
    #[command(about = "List the stored secret names and when they changed (never the values)")]
    List {
        #[arg(long, value_name = "FILE", help = CONFIG_HELP)]
        config: Option<PathBuf>,
    },
}

const COMMAND_TOPICS: &[(&str, &str)] = &[
    ("run", config::CONFIG_TOPIC),
    ("ca", "install#2-install-admin-session"),
    ("secret", "configuration#secret-stores"),
    ("status", credshim_mitm::guide::AUDIT_LOG_TOPIC),
    ("enable", switches::TOPIC),
    ("disable", switches::TOPIC),
    ("switches", switches::TOPIC),
    ("preset", "configuration#writing-rules"),
    ("add", changes::ADD_TOPIC),
    ("propose", changes::PROPOSE_TOPIC),
    ("review", review::TOPIC),
    ("config", draft::TOPIC),
    ("config policy", draft::POLICY_TOPIC),
    ("env", "install#4-use-it-developer-session"),
    ("doctor", "troubleshooting#credshim-doctor"),
    ("docs", ""),
    ("tail", credshim_mitm::guide::AUDIT_LOG_TOPIC),
    ("dashboard", dashboard::TOPIC),
    ("verify", "install#5-verify-the-isolation-developer-session"),
    ("service", "install"),
    ("service reload", "configuration#applying-changes"),
    (
        "service upgrade",
        "install#updating-to-a-new-release-admin-session",
    ),
    ("ssh", "ssh#configuration"),
    ("aws", "aws"),
    ("aws sso", "aws#aws-iam-identity-center-sso"),
    ("aws sso request", request::SSO_REQUEST_TOPIC),
    ("ntfy", request::SSO_REQUEST_TOPIC),
    ("aws eks", eks::TOPIC),
    ("op", op::TOPIC),
    ("op import", op::IMPORT_TOPIC),
    ("op store", op::IMPORT_TOPIC),
    ("op plan", op::IMPORT_TOPIC),
    ("op remove", op::IMPORT_TOPIC),
    ("op log", op::LOG_TOPIC),
];

fn command_topic(path: &str) -> &'static str {
    let mut path = path;
    loop {
        if let Some((_, topic)) = COMMAND_TOPICS.iter().find(|(name, _)| *name == path) {
            return topic;
        }
        match path.rsplit_once(' ') {
            Some((parent, _)) => path = parent,
            None => return "troubleshooting",
        }
    }
}

fn docs_command(topic: &str) -> String {
    format!("credshim docs {topic}").trim_end().to_string()
}

fn with_docs_footers(command: clap::Command, path: &str) -> clap::Command {
    let names: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_string())
        .collect();
    names.into_iter().fold(command, |command, name| {
        let path = format!("{path} {name}").trim_start().to_string();
        command.mut_subcommand(&name, |sub| {
            with_docs_footers(sub, &path)
                .after_help(format!("Docs: {}", docs_command(command_topic(&path))))
        })
    })
}

fn cli() -> clap::Command {
    with_docs_footers(
        Cli::command().after_help(
            "Docs: credshim docs (built in, for this version); when something fails: credshim docs troubleshooting",
        ),
        "",
    )
}

fn command_path(matches: &clap::ArgMatches) -> String {
    let mut path = Vec::new();
    let mut matches = matches;
    while let Some((name, sub)) = matches.subcommand() {
        path.push(name);
        matches = sub;
    }
    path.join(" ")
}

#[tokio::main]
async fn main() -> ExitCode {
    let matches = cli().get_matches();
    let path = command_path(&matches);
    let parsed = Cli::from_arg_matches(&matches).unwrap_or_else(|err| err.exit());
    match dispatch(parsed.command).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let mut stderr = std::io::stderr();
            let _ = writeln!(
                stderr,
                "Error: {}",
                terminal::printable_lines(&format!("{err:?}"))
            );
            let topic = err
                .downcast_ref::<config::Invalid>()
                .map_or_else(|| command_topic(&path), |invalid| invalid.topic);
            let _ = writeln!(stderr, "docs: {}", docs_command(topic));
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(command: Command) -> anyhow::Result<()> {
    harden::disable_core_dumps()?;
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a rustls crypto provider is already installed"))?;
    match command {
        Command::Run {
            config,
            check: true,
            ..
        } => {
            init_logging(None)?;
            check(config.as_deref())
        }
        Command::Run { config, listen, .. } => run(config.as_deref(), listen).await,
        Command::Ca {
            command: CaCommand::Init { dir },
        } => {
            init_logging(None)?;
            ca_init(&ca_dir_or_default(dir)?)
        }
        Command::Ca {
            command: CaCommand::Bundle { dir, out },
        } => {
            init_logging(None)?;
            ca_bundle(&ca_dir_or_default(dir)?, out.as_deref())
        }
        Command::Secret {
            command: SecretCommand::Set { name, config },
        } => {
            init_logging(None)?;
            secret_set(config.as_deref(), &name)
        }
        Command::Secret {
            command: SecretCommand::List { config },
        } => {
            init_logging(None)?;
            secret_list(config.as_deref())
        }
        Command::Status { config } => status(config.as_deref()).await,
        Command::Enable {
            name,
            duration,
            reason,
            config,
        } => {
            switches::enable(
                config.as_deref(),
                &switches::Change {
                    name: &name,
                    duration,
                    reason: reason.as_deref(),
                },
            )
            .await
        }
        Command::Disable {
            name,
            duration,
            reason,
            config,
        } => {
            switches::disable(
                config.as_deref(),
                &switches::Change {
                    name: &name,
                    duration,
                    reason: reason.as_deref(),
                },
            )
            .await
        }
        Command::Switches { config } => switches::list(config.as_deref()).await,
        Command::Add {
            preset,
            name,
            from,
            var,
            socket,
            config,
        } => {
            request::add(request::Add {
                preset: &preset,
                name: name.as_deref(),
                from: from.as_deref(),
                var: var.as_deref(),
                socket,
                config,
            })
            .await
        }
        Command::Propose {
            file,
            note,
            socket,
            config,
        } => request::propose(&file, note.as_deref(), socket, config).await,
        Command::Review { id, reject, config } => {
            review::run(id.as_deref(), reject, config.as_deref())
        }
        Command::Preset { name } => {
            let rendered = preset::render(&name).context("unknown preset")?;
            write!(std::io::stdout(), "{rendered}")?;
            write!(std::io::stderr(), "{}", preset_steps(&name, &rendered)?)?;
            Ok(())
        }
        Command::Config {
            command: ConfigCommand::Check { file },
        } => {
            write!(
                std::io::stdout(),
                "{}",
                draft::check(&file, &handoff::Handoff::current())?
            )?;
            Ok(())
        }
        Command::Config {
            command: ConfigCommand::Policy { file },
        } => {
            write!(std::io::stdout(), "{}", draft::policy(&file)?)?;
            Ok(())
        }
        Command::Env {
            config,
            ca_cert,
            bundle,
            keys,
        } => {
            if keys {
                print_keys(config.as_deref()).await
            } else {
                print_env(config.as_deref(), ca_cert, bundle)
            }
        }
        Command::Doctor {
            config,
            proxy,
            ca_cert,
            snippets,
            no_runtimes,
            verbose,
        } => {
            if snippets {
                write!(std::io::stdout(), "{}", doctor::snippets())?;
                return Ok(());
            }
            run_doctor(config.as_deref(), proxy, ca_cert, !no_runtimes, verbose).await
        }
        Command::Docs { topic, toc, lang } => {
            let lang = lang.unwrap_or_else(docs::Lang::from_env);
            write!(
                std::io::stdout(),
                "{}",
                docs::render(topic.as_deref(), toc, lang)?
            )?;
            Ok(())
        }
        Command::Dashboard {
            socket,
            config,
            port,
            no_open,
        } => {
            dashboard::run(dashboard::Options {
                socket,
                config,
                port,
                open: !no_open,
            })
            .await
        }
        Command::Tail {
            config,
            lines,
            no_follow,
            id,
        } => {
            let config = load_config(config.as_deref())?.config;
            let path = config.audit.path.context("no [audit] path is configured")?;
            match id {
                Some(id) => tail::show(&path, &id),
                None => tail::run(&path, lines, !no_follow).await,
            }
        }
        Command::Verify { print } => service::verify(print),
        Command::Service {
            command:
                ServiceCommand::Install {
                    print,
                    upgrade,
                    user,
                },
        } => service::install(print, upgrade, user),
        Command::Service {
            command: ServiceCommand::Reload { print },
        } => service::reload(print),
        Command::Service {
            command: ServiceCommand::Upgrade { version, print },
        } => service::upgrade(print, version),
        Command::Ssh {
            command: SshCommand::Keygen { name, config },
        } => {
            init_logging(None)?;
            ssh_keygen(config.as_deref(), &name)
        }
        Command::Aws {
            command:
                AwsCommand::Sso {
                    command:
                        SsoCommand::Login {
                            session,
                            use_device_code,
                            config,
                        },
                },
        } => {
            init_logging(None)?;
            aws_sso_login(config.as_deref(), &session, use_device_code).await
        }
        Command::Aws {
            command:
                AwsCommand::Sso {
                    command:
                        SsoCommand::Request {
                            session,
                            wait,
                            socket,
                            config,
                        },
                },
        } => request::sso_login(&session, wait, socket, config).await,
        Command::Op(args) => {
            init_logging(None)?;
            op::run(args).await
        }
        Command::Ntfy {
            command: NtfyCommand::Topic { config },
        } => {
            init_logging(None)?;
            ntfy_topic(config.as_deref())
        }
        Command::Aws {
            command:
                AwsCommand::Sso {
                    command: SsoCommand::Logout { session, config },
                },
        } => {
            init_logging(None)?;
            aws_sso_logout(config.as_deref(), &session).await
        }
        Command::Aws {
            command:
                AwsCommand::Eks {
                    command:
                        EksCommand::GetToken {
                            cluster_name,
                            region,
                            profile,
                            role_arn,
                            output: _,
                        },
                },
        } => {
            eks::get_token(&eks::GetToken {
                cluster_name: &cluster_name,
                region: region.as_deref(),
                profile: profile.as_deref(),
                role_arn: role_arn.as_deref(),
            })
            .await
        }
    }
}

fn load_env_config(config_path: Option<&Path>) -> anyhow::Result<(config::Config, BaseUrls)> {
    let config = load_config(config_path)?.config;
    for spec in &config.rules {
        Rule::from_spec(spec.clone())?;
    }
    let base_urls = BaseUrls::from_specs(&config.rules)?;
    Ok((config, base_urls))
}

async fn print_keys(config_path: Option<&Path>) -> anyhow::Result<()> {
    if config_path.is_none()
        && load_config(None)?.source.is_none()
        && let Some(socket) =
            std::env::var_os(dashboard::SOCKET_VARIABLE).filter(|value| !value.is_empty())
    {
        write!(
            std::io::stdout(),
            "{}",
            request::keys(Path::new(&socket)).await?
        )?;
        return Ok(());
    }
    let (config, base_urls) = load_env_config(config_path)?;
    write!(
        std::io::stdout(),
        "{}",
        env::render_keys(&config, &base_urls)?
    )?;
    Ok(())
}

fn print_env(
    config_path: Option<&Path>,
    ca_cert: Option<PathBuf>,
    bundle: Option<PathBuf>,
) -> anyhow::Result<()> {
    let (config, _) = load_env_config(config_path)?;
    let ca_dir = config.ca_dir()?;
    let cert = ca_cert.unwrap_or_else(|| ca_dir.join(credshim_mitm::ca::CERT_FILE));
    let bundle = bundle.unwrap_or_else(|| ca_dir.join(credshim_mitm::ca::BUNDLE_FILE));
    check_trust_files(&cert, &bundle)?;
    for (path, fix) in [
        (&cert, "credshim ca init"),
        (&bundle, "credshim ca bundle --out <file>"),
    ] {
        if !path.exists() {
            writeln!(
                std::io::stderr(),
                "credshim: {} does not exist yet; create it with `{fix}`",
                path.display()
            )?;
        }
    }
    let rendered = env::render(
        &config,
        &env::CaFiles {
            cert: &cert,
            bundle: &bundle,
        },
    )?;
    write!(std::io::stdout(), "{rendered}")?;
    Ok(())
}

async fn run_doctor(
    config_path: Option<&Path>,
    proxy: Option<SocketAddr>,
    ca_cert: Option<PathBuf>,
    runtimes: bool,
    verbose: bool,
) -> anyhow::Result<()> {
    let proxy = proxy.or_else(doctor::proxy_from_env);
    let ca_cert = ca_cert.or_else(|| {
        std::env::var_os("NODE_EXTRA_CA_CERTS")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    });
    let (proxy, ca_cert) = match (proxy, ca_cert) {
        (Some(proxy), Some(ca_cert)) => (proxy, ca_cert),
        (proxy, ca_cert) => {
            let config = config::load(config_path)?.config;
            (
                proxy.unwrap_or_else(|| config.listen()),
                match ca_cert {
                    Some(path) => path,
                    None => config.ca_dir()?.join(credshim_mitm::ca::CERT_FILE),
                },
            )
        }
    };
    let passed = doctor::run(&doctor::Inputs {
        proxy,
        ca_cert,
        runtimes,
        verbose,
    })
    .await?;
    if !passed {
        bail!("doctor found problems");
    }
    Ok(())
}

fn details(config: &config::Config, source: Option<&Path>) -> Details {
    if config.audit.path.is_none() {
        return Details::NoAuditLog;
    }
    Details::Command(handoff::Handoff::current().as_service("tail", source) + " --id")
}

fn preset_steps(name: &str, rendered: &str) -> anyhow::Result<String> {
    let (config, table) = config::parse(rendered).map_err(|problem| problem.error)?;
    let mut steps = Vec::new();
    if preset::http_preset(name).is_some() {
        steps.push(format!(
            "Or skip these steps: `credshim add {name}` adds it as it is, with a new key typed at a terminal, without the admin (credshim docs {}).",
            changes::ADD_TOPIC
        ));
    }
    steps.push(format!(
        "Hand it to the admin: `credshim propose <file>` with a draft that has it; they apply it with `{}` (credshim docs {}).",
        handoff::Handoff::current().as_admin("review <id>"),
        changes::PROPOSE_TOPIC
    ));
    steps.push(
        "Or add it to the config by hand (credshim docs configuration#writing-rules); `credshim config check <file>` checks a draft that has it.".to_string(),
    );
    if name == preset::AWS_SSO_PRESET {
        steps.push(
            "Replace start_url, region, account_id and role_name with your organization's."
                .to_string(),
        );
    }
    steps.extend(draft::apply_steps(
        &config,
        &table,
        &handoff::Handoff::current(),
    ));
    Ok(format!(
        "credshim: next steps for this {name} preset:\n{}",
        draft::numbered(&steps)
    ))
}

fn load_config(path: Option<&Path>) -> anyhow::Result<config::Loaded> {
    let loaded = config::load(path)?;
    if let Some(source) = &loaded.source {
        harden::check_private(source, "config file")?;
    }
    Ok(loaded)
}

fn init_logging(audit: Option<File>) -> anyhow::Result<()> {
    let stderr = fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_filter(
            EnvFilter::try_from_env("CREDSHIM_LOG").unwrap_or_else(|_| EnvFilter::new("info")),
        );
    let audit = audit.map(|file| {
        fmt::layer()
            .json()
            .with_writer(Mutex::new(file))
            .with_filter(Targets::new().with_target(AUDIT_TARGET, tracing::Level::INFO))
    });
    tracing_subscriber::registry()
        .with(stderr)
        .with(audit)
        .try_init()
        .context("could not install the logger")
}

async fn run(config_path: Option<&Path>, listen: Option<SocketAddr>) -> anyhow::Result<()> {
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("could not listen for SIGHUP")?;
    let loaded = load_config(config_path)?;
    let config = loaded.config;
    let backend = config.secrets()?.with_resolved_program()?;
    check_state_paths(&config, &backend)?;
    let audit = config
        .audit
        .path
        .as_deref()
        .map(open_audit_log)
        .transpose()?;
    init_logging(audit)?;
    if let Err(err) = harden::raise_open_file_limit() {
        tracing::warn!(error = %err, "could not raise the open file limit");
    }
    match &loaded.source {
        Some(path) => tracing::info!(
            config = %path.display(),
            rules = config.rules.len(),
            oauth = config.oauth.len(),
            "loaded config"
        ),
        None => tracing::info!("no config file; running without rules"),
    }

    let upstream = Upstream::new()?;
    let switch_defaults = switches::defaults(&config)?;
    let switchboard = Arc::new(Switchboard::open(Some(config.switches_path()?)));
    let mut sources =
        Sources::new(backend, &config, upstream.clone())?.with_switches(switchboard.switches());
    let mut proxy_config = ProxyConfig::new(listen.unwrap_or_else(|| config.listen()));
    proxy_config.switchboard = switchboard.clone();
    proxy_config.allow_non_loopback = config.listen.allow_non_loopback;
    proxy_config.base_url_listen = config.listen.base_url_addr;
    proxy_config.doctor_ca = sources.ca()?;
    if proxy_config.doctor_ca.is_none() {
        tracing::info!(
            "no CA yet, so `credshim doctor` cannot check TLS; create one with `credshim ca init`"
        );
    }
    let _agent = if config.ssh_keys.is_empty() {
        None
    } else {
        Some(start_ssh_agent(
            &config,
            sources.store()?.as_ref(),
            switchboard.switches(),
        )?)
    };
    if !config.oauth.is_empty() {
        let oauth = load_oauth(
            &config,
            sources.store()?.as_ref(),
            VaultKey::CreateIfMissing,
        )?;
        sources.set_oauth(Arc::new(oauth));
    }
    let routing = sources.build(&config)?;
    let sso_logins = sso_login_requests(&config, &mut sources, &upstream)?;
    if let Some(requests) = &sso_logins {
        requests.set_provider(sso_provider(&routing));
    }
    if !routing.scrub {
        tracing::warn!("response scrubbing is disabled");
    }
    proxy_config.stats = Arc::new(Stats::new(credshim_mitm::audit::rule_names(
        &routing.injector,
        routing.aws.as_deref(),
    )));
    proxy_config.intercept = routing.intercept;
    proxy_config.injector = routing.injector;
    proxy_config.oauth = routing.oauth;
    proxy_config.aws = routing.aws;
    proxy_config.scrub = routing.scrub;
    proxy_config.base_urls = routing.base_urls;
    let mut guide = Guide::new(details(&config, loaded.source.as_deref())).with_enable(
        handoff::Handoff::current().as_service(
            &format!(
                "enable {} --for 30m",
                credshim_mitm::guide::SWITCH_PLACEHOLDER
            ),
            loaded.source.as_deref(),
        ),
    );
    if sso_logins.is_some() {
        guide = guide.with_sso_requests();
    }
    proxy_config.guide = guide;
    switchboard.declare(switch_defaults);
    let op_items = Arc::new(op::Broker::new(
        switchboard.switches(),
        config
            .audit
            .path
            .as_deref()
            .map(op::AuditLog::open)
            .transpose()?,
    ));
    serve_op_items(&op_items, &config, &mut sources)?;
    let _status = config
        .status
        .socket
        .as_deref()
        .map(|path| {
            harden::check_private(path, "status socket")?;
            credshim_mitm::serve_status(path, proxy_config.stats.clone(), switchboard.clone())
                .with_context(|| format!("could not open status socket {}", path.display()))
        })
        .transpose()?;
    let (reload_requests, mut reload_queue) = tokio::sync::mpsc::channel::<changes::ReloadReply>(4);
    let view = config
        .view
        .socket
        .as_deref()
        .map(|path| {
            // The socket itself is recreated with its own mode (0666 when other users may
            // connect), so only the directory that holds it must be private.
            if let Some(dir) = path.parent() {
                harden::check_private_dir(dir, "directory holding the view socket")?;
            }
            let mut view = credshim_mitm::View::new(
                proxy_config.stats.clone(),
                switchboard.clone(),
                config.audit.path.clone(),
            )
            .with_clients(config.view.client_uids.clone().unwrap_or_default());
            if let Some(source) = &loaded.source {
                view = view.with_changes(Arc::new(changes::Daemon::new(
                    source.clone(),
                    reload_requests.clone(),
                )));
            }
            if let Some(requests) = &sso_logins {
                view = view.with_sso_logins(requests.clone(), tokio::runtime::Handle::current());
            }
            let view = Arc::new(view.with_op_items(op_items.clone()));
            view.set_policy(draft::policy_json(
                &config,
                &policy_marks(loaded.source.as_deref()),
            ));
            let server = credshim_mitm::serve_view(path, view.clone())
                .with_context(|| format!("could not open view socket {}", path.display()))?;
            anyhow::Ok((view, server))
        })
        .transpose()?;
    let running = RunningConfig {
        config: &config,
        table: &loaded.table,
    };
    let proxy = Proxy::bind(proxy_config, upstream).await?;
    let reloader = proxy.reloader();
    let stopped = proxy.wait();
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shutting down");
                break;
            }
            _ = hangup.recv() => {
                let reloaded = tokio::task::block_in_place(|| {
                    reload(
                        config_path,
                        &mut sources,
                        &reloader,
                        &running,
                        &switchboard,
                        view.as_ref().map(|(view, _)| (view.as_ref(), op_items.as_ref())),
                        sso_logins.as_deref(),
                    )
                });
                if let Err(err) = reloaded {
                    tracing::error!(error = format!("{err:#}"), "reload failed; keeping the running config");
                }
            }
            Some(reply) = reload_queue.recv() => {
                let reloaded = tokio::task::block_in_place(|| {
                    reload(
                        config_path,
                        &mut sources,
                        &reloader,
                        &running,
                        &switchboard,
                        view.as_ref().map(|(view, _)| (view.as_ref(), op_items.as_ref())),
                        sso_logins.as_deref(),
                    )
                });
                if let Err(err) = &reloaded {
                    tracing::error!(error = format!("{err:#}"), "reload failed; keeping the running config");
                }
                let _ = reply.send(reloaded.map_err(|err| format!("{err:#}")));
            }
        }
    }
    Ok(())
}

fn serve_op_items(
    broker: &op::Broker,
    config: &config::Config,
    sources: &mut Sources,
) -> anyhow::Result<()> {
    let store = if config.op_items.is_empty() {
        None
    } else {
        Some(sources.store()?)
    };
    broker.serve(config.op_items.clone(), store);
    Ok(())
}

struct RunningConfig<'a> {
    config: &'a config::Config,
    table: &'a toml::Table,
}

fn reload(
    config_path: Option<&Path>,
    sources: &mut Sources,
    reloader: &Reloader,
    running: &RunningConfig<'_>,
    switchboard: &Switchboard,
    view: Option<(&credshim_mitm::View, &op::Broker)>,
    sso_logins: Option<&LoginRequests>,
) -> anyhow::Result<()> {
    let loaded = load_config(config_path)?;
    let mut defaults = switches::defaults(&loaded.config)?;
    for (name, state) in switches::defaults_until_restart(running.config) {
        defaults.entry(name).or_insert(state);
    }
    let routing = sources.build(&loaded.config)?;
    let aws_rules = routing.aws.as_ref().map_or(0, |aws| aws.rules().len());
    let provider = sso_provider(&routing);
    reloader.reload(routing)?;
    if let Some(requests) = sso_logins {
        requests.set_provider(provider);
    }
    switchboard.declare(defaults);
    if let Some((view, op_items)) = view {
        serve_op_items(op_items, &loaded.config, sources)?;
        view.set_policy(draft::policy_json(
            &loaded.config,
            &policy_marks(loaded.source.as_deref()),
        ));
    }
    for section in routing::restart_only_changes(running.table, &loaded.table) {
        tracing::warn!(
            section,
            "this section changed, but it takes effect only after a restart"
        );
    }
    tracing::info!(
        rules = loaded.config.rules.len(),
        aws_rules,
        "reloaded config"
    );
    Ok(())
}

fn sso_provider(routing: &credshim_mitm::Reload) -> Option<Arc<SsoProvider>> {
    routing.aws.as_ref().and_then(|aws| aws.sso().cloned())
}

fn sso_login_requests(
    config: &config::Config,
    sources: &mut Sources,
    upstream: &Upstream,
) -> anyhow::Result<Option<Arc<LoginRequests>>> {
    let Some(ntfy) = &config.ntfy else {
        return Ok(None);
    };
    let store = sources.store()?;
    let transport: Arc<dyn credshim_aws::sso::Transport> =
        Arc::new(UpstreamTransport::new(upstream.clone()));
    let ntfy = Ntfy::new(ntfy.server(), store.clone(), transport.clone())
        .context("[ntfy] cannot be used")?;
    if let Err(err) = ntfy.check() {
        tracing::warn!(
            error = %err,
            "AWS SSO login requests fail until this is fixed; a person makes a topic with `credshim ntfy topic` in the admin session"
        );
    }
    Ok(Some(Arc::new(LoginRequests::new(ntfy, store, transport))))
}

fn ntfy_topic(config_path: Option<&Path>) -> anyhow::Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!(
            "`credshim ntfy topic` prints the topic for a person to subscribe to on their phone, so it never passes through a pipe, a script or an agent (stdin is not a TTY); ask the person to run: {}",
            handoff::Handoff::current().as_service("ntfy topic", config_path)
        );
    }
    let loaded = load_config(config_path)?;
    let server = loaded
        .config
        .ntfy
        .as_ref()
        .map_or(DEFAULT_NTFY_SERVER, |ntfy| ntfy.server())
        .trim_end_matches('/')
        .to_string();
    let store = loaded.config.secrets()?.open()?;
    let topic = credshim_aws::sso::store_new_topic(store.as_ref())?;
    let mut stderr = std::io::stderr();
    writeln!(
        stderr,
        "stored a new ntfy topic. In the ntfy app on your phone, subscribe to this topic on {server}:\n\n  {topic}\n\nKeep it to yourself: whoever knows it can send notifications that look like CredShim's. An older topic gets no more requests; unsubscribe from it. A running credshim uses the new topic from the next request."
    )?;
    if loaded.config.ntfy.is_none() {
        writeln!(
            stderr,
            "the config has no [ntfy] section yet, so the proxy takes no login requests; add it and restart the service"
        )?;
    }
    Ok(())
}

fn policy_marks(source: Option<&Path>) -> changes::Marks {
    source.map_or_else(changes::Marks::default, |source| {
        changes::Marks::load(&changes::config_dir_of(source))
    })
}

fn check(config_path: Option<&Path>) -> anyhow::Result<()> {
    let config = load_config(config_path)?.config;
    let backend = config.secrets()?.with_resolved_program()?;
    check_state_paths(&config, &backend)?;
    let mut sources = Sources::new(backend, &config, Upstream::new()?)?;
    if !config.ssh_keys.is_empty() {
        ssh_entries(&config, sources.store()?.as_ref())?;
    }
    if !config.oauth.is_empty() {
        let oauth = load_oauth(&config, sources.store()?.as_ref(), VaultKey::MayBeMissing)?;
        sources.set_oauth(Arc::new(oauth));
    }
    sources.build(&config)?;
    writeln!(
        std::io::stderr(),
        "credshim: the config and the secrets its rules use load"
    )?;
    Ok(())
}

type ScrubSources = Vec<Arc<dyn ScrubSource>>;

fn load_aws(
    config: &config::Config,
    store: &Arc<dyn SecretStore>,
    upstream: &Upstream,
) -> anyhow::Result<Option<(Aws, ScrubSources)>> {
    if !config.has_aws() {
        return Ok(None);
    }
    let (sessions, rules) = config.aws_rules()?;
    let mut signer = Signer::default();
    let mut roles = Vec::new();
    let mut assumed = Vec::new();
    for rule in &rules {
        match rule.source() {
            credshim_aws::Source::Static {
                access_key_id,
                secret_access_key,
            } => {
                let credentials = AwsCredentials::new(
                    required_secret(store.as_ref(), access_key_id)?,
                    required_secret(store.as_ref(), secret_access_key)?,
                    None,
                )
                .with_context(|| format!("aws_key {:?} cannot be used", rule.name()))?;
                signer.insert(rule.name(), rule.dummy(), credentials);
            }
            credshim_aws::Source::Sso(role) => roles.push((
                rule.name().to_string(),
                role.clone(),
                rule.dummy().to_string(),
            )),
            credshim_aws::Source::AssumeRole(role) => assumed.push((
                rule.name().to_string(),
                role.clone(),
                rule.dummy().to_string(),
            )),
        }
    }
    let sso = (!roles.is_empty()).then(|| {
        Arc::new(SsoProvider::new(
            sessions,
            roles,
            store.clone(),
            Arc::new(UpstreamTransport::new(upstream.clone())),
            SsoOptions::default(),
        ))
    });
    let assume = (!assumed.is_empty()).then(|| {
        Arc::new(AssumeProvider::new(
            assumed,
            Arc::new(UpstreamTransport::new(upstream.clone())),
            credshim_aws::assume::REFRESH_BEFORE,
        ))
    });
    let max_body = config
        .aws
        .max_body_bytes
        .unwrap_or(credshim_aws::DEFAULT_MAX_BODY);
    let mut aws = Aws::new(rules, signer).with_max_body(max_body);
    if let Some(sso) = &sso {
        aws = aws.with_sso(sso.clone());
    }
    if let Some(assume) = &assume {
        aws = aws.with_assume(assume.clone());
    }
    let mut scrub_sources: ScrubSources = Vec::new();
    if let Some(sso) = sso {
        scrub_sources.push(sso);
    }
    if let Some(assume) = assume {
        scrub_sources.push(assume);
    }
    Ok(Some((aws, scrub_sources)))
}

fn sso_session(config: &config::Config, name: &str) -> anyhow::Result<SsoSession> {
    let (sessions, _) = config.aws_rules()?;
    sessions
        .into_iter()
        .find(|session| session.name() == name)
        .with_context(|| format!("no [[aws_sso_session]] is named {name:?}"))
}

async fn aws_sso_login(
    config_path: Option<&Path>,
    name: &str,
    use_device_code: bool,
) -> anyhow::Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!(
            "`credshim aws sso login` is for a person at a terminal with a browser (stdin is not a TTY); ask them to run: {}",
            handoff::Handoff::current().as_service(
                &format!("aws sso login {}", handoff::shell_word(name)),
                config_path
            )
        );
    }
    let config = load_config(config_path)?.config;
    let session = sso_session(&config, name)?;
    let store = config.secrets()?.open()?;
    let transport = UpstreamTransport::new(Upstream::new()?);
    let flow = if use_device_code {
        credshim_aws::sso::Flow::DeviceCode
    } else {
        credshim_aws::sso::Flow::browser()
    };
    credshim_aws::sso::login(&session, &transport, store.as_ref(), flow, |prompt| {
        let minutes = prompt.expires_in.as_secs().div_ceil(60);
        let _ = match &prompt.user_code {
            Some(code) => writeln!(
                std::io::stderr(),
                "Open {url} in a browser and confirm the code {code}.\nWaiting up to {minutes} minutes for the approval...",
                url = prompt.url,
            ),
            None if browser::open(&prompt.url) => writeln!(
                std::io::stderr(),
                "Opening this URL in a browser on this computer. If no page opens, open it yourself, then allow the access:\n\n{url}\n\nAllow only the page this login opened or you opened from this URL. If the browser is on another computer, stop and rerun with --use-device-code.\nWaiting up to {minutes} minutes for the approval...",
                url = prompt.url,
            ),
            None => writeln!(
                std::io::stderr(),
                "Open this URL in a browser on this computer and allow the access:\n\n{url}\n\nAllow only the page you opened from this URL. If the browser is on another computer, stop and rerun with --use-device-code.\nWaiting up to {minutes} minutes for the approval...",
                url = prompt.url,
            ),
        };
    })
    .await?;
    writeln!(
        std::io::stderr(),
        "logged in to AWS SSO session {name}; a running credshim uses it from its next AWS request"
    )?;
    Ok(())
}

async fn aws_sso_logout(config_path: Option<&Path>, name: &str) -> anyhow::Result<()> {
    let config = load_config(config_path)?.config;
    let session = sso_session(&config, name)?;
    let store = config.secrets()?.open()?;
    let transport = UpstreamTransport::new(Upstream::new()?);
    let mut stderr = std::io::stderr();
    match credshim_aws::sso::logout(&session, &transport, store.as_ref()).await? {
        credshim_aws::sso::LogoutOutcome::NotLoggedIn => {
            writeln!(stderr, "AWS SSO session {name} was not logged in")?
        }
        credshim_aws::sso::LogoutOutcome::Revoked => writeln!(
            stderr,
            "logged out of AWS SSO session {name}; role credentials a running credshim already holds stay valid until they expire"
        )?,
        credshim_aws::sso::LogoutOutcome::RemovedWithoutRevoking(reason) => writeln!(
            stderr,
            "removed the AWS SSO login for {name}, but IAM Identity Center did not confirm the logout ({reason}); sign out in the browser to end the session"
        )?,
    }
    Ok(())
}

fn ssh_entries(
    config: &config::Config,
    store: &dyn SecretStore,
) -> anyhow::Result<Vec<(SshRule, SigningKey)>> {
    SshRule::from_specs(&config.ssh_keys)?
        .into_iter()
        .map(|rule| {
            let secret = required_secret(store, rule.secret_name())?;
            let signer = SigningKey::from_secret(&secret).with_context(|| {
                format!(
                    "ssh_key {:?}: secret {:?} cannot be used",
                    rule.name(),
                    rule.secret_name()
                )
            })?;
            Ok((rule, signer))
        })
        .collect()
}

fn start_ssh_agent(
    config: &config::Config,
    store: &dyn SecretStore,
    switches: Arc<credshim_core::Switches>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let entries = ssh_entries(config, store)?;
    let path = config.ssh_socket()?;
    let mut agent = Agent::new(entries).with_switches(switches);
    if let Some(uids) = &config.ssh.client_uids {
        agent = agent.with_clients(uids.clone());
    }
    Arc::new(agent)
        .bind(&path)
        .with_context(|| format!("could not open ssh agent socket {}", path.display()))
}

fn ssh_keygen(config_path: Option<&Path>, name: &str) -> anyhow::Result<()> {
    credshim_secrets::check_name(name)?;
    let store = load_config(config_path)?.config.secrets()?.open()?;
    if store.get(name)?.is_some() {
        bail!(
            "secret {name:?} already exists; choose another name so the key in use is not replaced"
        );
    }
    let (private, public) = SigningKey::generate(&format!("credshim:{name}"))?;
    store.set(name, private)?;
    writeln!(std::io::stdout(), "{}", public.to_openssh()?)?;
    writeln!(
        std::io::stderr(),
        "stored {name}; register the public key above with the server, then point an [[ssh_key]] rule at secret {name:?}"
    )?;
    Ok(())
}

fn check_state_paths(
    config: &config::Config,
    backend: &credshim_secrets::BackendConfig,
) -> anyhow::Result<()> {
    let ca_dir = config.ca_dir()?;
    harden::check_secret(&ca_dir.join(credshim_mitm::ca::KEY_FILE), "CA private key")?;
    check_trust_files(
        &ca_dir.join(credshim_mitm::ca::CERT_FILE),
        &ca_dir.join(credshim_mitm::ca::BUNDLE_FILE),
    )?;
    match backend {
        credshim_secrets::BackendConfig::AgeFile { path, identity } => {
            harden::check_secret(path, "secret store")?;
            let store = credshim_secrets::AgeFileStore::new(path.clone(), identity.clone());
            harden::check_secret(store.identity_path(), "secret store key")?;
        }
        credshim_secrets::BackendConfig::Command { command, .. } => {
            if let Some(program) = command.first() {
                harden::check_private(Path::new(program), "secret store command")?;
            }
        }
        credshim_secrets::BackendConfig::Keychain { .. } => {}
    }
    if !config.oauth.is_empty() {
        harden::check_secret(&config.vault_path()?, "OAuth token vault")?;
    }
    if let Some(path) = &config.audit.path {
        harden::check_private(path, "audit log")?;
    }
    harden::check_private(&config.switches_path()?, "saved switches")?;
    if !config.ssh_keys.is_empty()
        && let Some(dir) = config.ssh_socket()?.parent()
    {
        harden::check_private_dir(dir, "directory holding the ssh agent socket")?;
    }
    Ok(())
}

fn check_trust_files(cert: &Path, bundle: &Path) -> anyhow::Result<()> {
    harden::check_private(cert, "CA certificate")?;
    harden::check_private(bundle, "CA bundle")
}

async fn status(config_path: Option<&Path>) -> anyhow::Result<()> {
    let config = load_config(config_path)?.config;
    let socket = config
        .status
        .socket
        .context("no [status] socket is configured")?;
    let mut stream = tokio::net::UnixStream::connect(&socket)
        .await
        .with_context(|| format!("could not connect to {}", socket.display()))?;
    tokio::io::AsyncWriteExt::shutdown(&mut stream).await?;
    let mut body = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut stream, &mut body).await?;
    write!(std::io::stdout(), "{body}")?;
    Ok(())
}

fn load_secrets(store: &dyn SecretStore, rules: &RuleSet) -> anyhow::Result<Secrets> {
    let names: BTreeSet<&str> = rules
        .rules()
        .iter()
        .filter_map(|rule| rule.secret_name())
        .collect();
    let mut secrets = Secrets::new();
    for name in names {
        secrets.insert(name, required_secret(store, name)?);
    }
    Ok(secrets)
}

fn required_secret(store: &dyn SecretStore, name: &str) -> anyhow::Result<SecretString> {
    store
        .get(name)?
        .with_context(|| format!("secret {name:?} is not set; run `credshim secret set {name}`"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VaultKey {
    CreateIfMissing,
    MayBeMissing,
}

fn load_oauth(
    config: &config::Config,
    store: &dyn SecretStore,
    vault_key: VaultKey,
) -> anyhow::Result<OAuth> {
    let providers = config
        .oauth
        .iter()
        .map(|spec| {
            let client_secret = spec
                .client_secret_name()
                .map(|name| required_secret(store, name))
                .transpose()?;
            Ok(Provider::new(spec.clone(), client_secret)?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let key = match store.get(VAULT_KEY_SECRET)? {
        Some(key) => key,
        None if vault_key == VaultKey::MayBeMissing => Vault::generate_key(),
        None => {
            let key = Vault::generate_key();
            store.set(VAULT_KEY_SECRET, key.clone()).with_context(|| {
                format!("could not create the OAuth vault key; store an age identity as secret {VAULT_KEY_SECRET:?}")
            })?;
            tracing::info!(secret = VAULT_KEY_SECRET, "created the OAuth vault key");
            key
        }
    };
    let vault = Vault::open(config.vault_path()?, &key)?;
    Ok(OAuth::new(providers, vault)?.with_max_body(
        config
            .limits
            .max_token_body_bytes
            .unwrap_or(DEFAULT_MAX_BODY),
    ))
}

fn open_audit_log(path: &Path) -> anyhow::Result<File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("could not open audit log {}", path.display()))
}

fn secret_set(config_path: Option<&Path>, name: &str) -> anyhow::Result<()> {
    credshim_secrets::check_name(name)?;
    let loaded = load_config(config_path)?;
    let backend = loaded.config.secrets()?;
    if !std::io::stdin().is_terminal() {
        bail!(
            "`credshim secret set` takes the value from a person typing at a terminal, so a real secret never passes through a pipe, a script or an agent (stdin is not a TTY); ask the person to run: {}",
            handoff::Handoff::current().as_service(&format!("secret set {name}"), config_path)
        );
    }
    let store = backend.open()?;
    let value = non_empty_value(
        name,
        prompt_masked(&format!("value for {name}: "))
            .context("could not read the value from the terminal")?,
    )?;
    store.set(name, value)?;
    if let Some(source) = &loaded.source
        && let Err(err) = changes::Marks::replaced(&changes::config_dir_of(source), name)
    {
        writeln!(
            std::io::stderr(),
            "credshim: could not clear the mark of a key that came from a file: {err:#}"
        )?;
    }
    writeln!(std::io::stderr(), "stored {name}")?;
    Ok(())
}

fn prompt_masked(prompt: &str) -> std::io::Result<String> {
    rpassword::prompt_password_with_config(
        prompt,
        rpassword::ConfigBuilder::new()
            .password_feedback_mask('*')
            .build(),
    )
}

fn non_empty_value(name: &str, value: String) -> anyhow::Result<SecretString> {
    if value.is_empty() {
        bail!("the value for {name} is empty; nothing was stored");
    }
    Ok(SecretString::from(value))
}

fn secret_list(config_path: Option<&Path>) -> anyhow::Result<()> {
    let store = load_config(config_path)?.config.secrets()?.open()?;
    let mut stdout = std::io::stdout();
    for info in store.list()? {
        let updated = time::OffsetDateTime::from(info.updated_at)
            .format(&time::format_description::well_known::Rfc3339)?;
        writeln!(stdout, "{}\t{updated}", info.name)?;
    }
    Ok(())
}

fn ca_init(dir: &Path) -> anyhow::Result<()> {
    CertificateAuthority::init(dir)?;
    write_public(
        &dir.join(credshim_mitm::ca::BUNDLE_FILE),
        credshim_mitm::ca::trust_bundle(dir)?.as_bytes(),
    )?;
    let cert = dir.join(credshim_mitm::ca::CERT_FILE);
    writeln!(std::io::stdout(), "{}", cert.display())?;
    Ok(())
}

fn ca_bundle(dir: &Path, out: Option<&Path>) -> anyhow::Result<()> {
    let bundle = credshim_mitm::ca::trust_bundle(dir)?;
    match out {
        Some(path) => write_public(path, bundle.as_bytes())?,
        None => std::io::stdout().write_all(bundle.as_bytes())?,
    }
    Ok(())
}

fn write_public(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let context = || format!("could not write {}", path.display());
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .with_context(context)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))
        .with_context(context)?;
    file.write_all(contents).with_context(context)
}

fn ca_dir_or_default(dir: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    match dir {
        Some(dir) => Ok(dir),
        None => config::default_ca_dir(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_set_rejects_an_empty_value() {
        assert!(non_empty_value("openai", credshim_testkit::fake_secret("set")).is_ok());
        let err = non_empty_value("openai", String::new()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the value for openai is empty; nothing was stored"
        );
    }

    #[test]
    fn every_docs_topic_the_binary_points_to_exists_in_both_languages() {
        let topics = COMMAND_TOPICS
            .iter()
            .map(|(_, topic)| topic.to_string())
            .filter(|topic| !topic.is_empty())
            .chain(credshim_mitm::Topic::ALL.iter().map(|topic| {
                format!(
                    "{}#{}",
                    credshim_mitm::guide::TROUBLESHOOTING,
                    topic.anchor()
                )
            }))
            .chain(
                config::SECTION_TOPICS
                    .iter()
                    .map(|(_, topic)| topic.to_string()),
            )
            .chain(
                doctor::CHECKS
                    .iter()
                    .map(|check| format!("troubleshooting#{check}")),
            )
            .chain(
                [
                    "troubleshooting",
                    config::CONFIG_TOPIC,
                    "configuration#writing-rules",
                    credshim_mitm::guide::AUDIT_LOG_TOPIC,
                    "troubleshooting#go-tools-on-macos",
                ]
                .map(str::to_string),
            );
        for topic in topics {
            for lang in [docs::Lang::En, docs::Lang::Ja] {
                assert!(docs::resolves(&topic, lang), "{topic} ({lang:?})");
            }
        }
    }

    fn commands(command: &clap::Command, path: &str) -> Vec<(String, clap::Command)> {
        command
            .get_subcommands()
            .flat_map(|sub| {
                let path = format!("{path} {}", sub.get_name())
                    .trim_start()
                    .to_string();
                std::iter::once((path.clone(), sub.clone())).chain(commands(sub, &path))
            })
            .collect()
    }

    #[test]
    fn every_command_and_option_explains_itself_in_help() {
        for (path, command) in commands(&cli(), "") {
            assert!(command.get_about().is_some(), "{path}");
            for arg in command.get_arguments() {
                assert!(
                    arg.get_help().is_some() || arg.get_possible_values().len() > 1,
                    "{path} {}",
                    arg.get_id()
                );
            }
        }
    }

    #[test]
    fn every_command_topic_names_a_command() {
        let paths: Vec<String> = commands(&cli(), "")
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        for (path, _) in COMMAND_TOPICS {
            assert!(paths.iter().any(|known| known == path), "{path}");
        }
    }
}
