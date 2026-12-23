use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, bail, ensure};
use credshim_mitm::{
    OpField, OpItemInfo, OpName, OpOrigin, OpReadRequest, ViewAnswer, ViewRequest, ask_view,
};
use secrecy::SecretString;
use zeroize::Zeroizing;

use super::item::{named, path_of, write_csv, write_value};
use super::{Format, field_ref, segments};
use crate::terminal::{printable, printable_lines};

pub struct Read<'a> {
    pub reference: &'a str,
    pub newline: bool,
    pub out_file: Option<&'a Path>,
    pub mode: u32,
    pub force: bool,
}

pub fn parse_mode(text: &str) -> Result<u32, String> {
    u32::from_str_radix(text, 8)
        .ok()
        .filter(|mode| *mode <= 0o777)
        .ok_or_else(|| "use an octal mode such as 0600".to_string())
}

pub fn note(text: &str) -> anyhow::Result<()> {
    writeln!(std::io::stderr(), "credshim: {}", printable_lines(text))?;
    Ok(())
}

pub fn unsupported(prefix: &str, args: &[String]) -> anyhow::Error {
    let command = args.first().map_or("", String::as_str);
    let shown = printable(&format!("{prefix}{command}"));
    match shown.as_str() {
        "signin" | "account" => anyhow::anyhow!(
            "`op {shown}` is not needed: CredShim answers in place of 1Password without a sign-in; read registered items with `op read` or `op item get`, and list them with `op item list`"
        ),
        _ => anyhow::anyhow!(
            "`op {shown}` does not go through CredShim, which only reads registered items (read, item get, item list, vault list, whoami); ask the person to do anything else in 1Password"
        ),
    }
}

fn origin() -> OpOrigin {
    let tty = rustix::termios::ttyname(std::io::stdin(), Vec::new())
        .or_else(|_| rustix::termios::ttyname(std::io::stderr(), Vec::new()));
    OpOrigin {
        cwd: std::env::current_dir()
            .ok()
            .map(|dir| dir.display().to_string()),
        tty: tty.ok().map(|name| name.to_string_lossy().into_owned()),
    }
}

async fn ask(request: &ViewRequest) -> anyhow::Result<ViewAnswer> {
    let socket = crate::dashboard::view_socket(None, None)?;
    match ask_view(&socket, request).await.with_context(|| {
        format!(
            "could not use the view socket {}; is the proxy running with [view] socket?",
            socket.display()
        )
    })? {
        ViewAnswer::Error { error } => bail!("{}", printable_lines(&error)),
        answer => Ok(answer),
    }
}

async fn ask_item(request: OpReadRequest) -> anyhow::Result<(OpItemInfo, Vec<OpField>)> {
    match ask(&ViewRequest::OpRead(request)).await? {
        ViewAnswer::OpItem { item, fields } => Ok((item, fields)),
        _ => bail!("the proxy gave an unexpected answer; is it older than this credshim?"),
    }
}

async fn ask_items() -> anyhow::Result<Vec<OpItemInfo>> {
    match ask(&ViewRequest::OpItems).await? {
        ViewAnswer::OpItems { items } => Ok(items),
        _ => bail!("the proxy gave an unexpected answer; is it older than this credshim?"),
    }
}

pub async fn read(options: &Read<'_>) -> anyhow::Result<()> {
    let parts = segments(options.reference)?;
    let (vault, item, field) = match parts.as_slice() {
        [vault, item, field] => (vault, item, field.clone()),
        [vault, item, section, field] => (vault, item, format!("{section}/{field}")),
        _ => bail!(
            "{:?} must be op://<vault>/<item>/[<section>/]<field>",
            options.reference
        ),
    };
    if let Some(path) = options.out_file {
        ensure!(
            options.force || !path.exists(),
            "{} exists; add --force to replace it",
            path.display()
        );
    }
    let (_, fields) = ask_item(OpReadRequest {
        vault: Some(vault.clone()),
        item: item.clone(),
        fields: Some(vec![field_ref(&field)]),
        reveal: true,
        origin: origin(),
    })
    .await?;
    let value = fields
        .into_iter()
        .next()
        .and_then(|field| field.value)
        .context("the proxy answered without the value")?
        .into_secret();
    let newline: &[u8] = if options.newline { b"\n" } else { b"" };
    match options.out_file {
        None => {
            let mut stdout = std::io::stdout();
            write_value(&mut stdout, &value)?;
            stdout.write_all(newline)?;
        }
        Some(path) => {
            let context = || format!("could not write {}", path.display());
            let mut open = std::fs::OpenOptions::new();
            open.write(true).mode(options.mode);
            if options.force {
                open.create(true).truncate(true);
            } else {
                open.create_new(true);
            }
            let mut file = open.open(path).with_context(context)?;
            file.set_permissions(std::fs::Permissions::from_mode(options.mode))
                .with_context(context)?;
            write_value(&mut file, &value).with_context(context)?;
            file.write_all(newline).with_context(context)?;
            writeln!(std::io::stdout(), "{}", path.display())?;
        }
    }
    Ok(())
}

fn asked_fields(fields: &[String]) -> anyhow::Result<Vec<String>> {
    fields
        .iter()
        .map(|field| {
            let name = match field.split_once('=') {
                Some(("label", name)) => name,
                Some(("type", _)) => {
                    bail!("--fields type=... is not supported; name the fields by label or id")
                }
                _ => field,
            };
            ensure!(!name.is_empty(), "--fields has an empty name");
            Ok(name.to_string())
        })
        .collect()
}

pub async fn get(
    item: String,
    vault: Option<String>,
    fields: &[String],
    reveal: bool,
    format: Format,
) -> anyhow::Result<()> {
    let asked = asked_fields(fields)?;
    let (info, found) = ask_item(OpReadRequest {
        vault,
        item,
        fields: (!asked.is_empty()).then(|| {
            asked
                .iter()
                .map(|field| field_ref(field))
                .collect::<Vec<_>>()
        }),
        reveal,
        origin: origin(),
    })
    .await?;
    if found.iter().any(|field| field.value.is_none()) {
        note("concealed values are left out; add --reveal to print them (each read is recorded)")?;
    }
    let mut stdout = std::io::stdout();
    match format {
        Format::Json => {
            let fields: Vec<serde_json::Value> = found
                .iter()
                .map(|field| json_field(&info, field))
                .collect::<Result<_, _>>()?;
            let shown = if asked.is_empty() {
                serde_json::json!({
                    "id": info.id,
                    "title": info.title,
                    "vault": info.vault,
                    "category": info.category,
                    "fields": fields,
                })
            } else if let [field] = fields.as_slice() {
                field.clone()
            } else {
                serde_json::Value::Array(fields)
            };
            let text = Zeroizing::new(serde_json::to_vec_pretty(&shown)?);
            stdout.write_all(&text)?;
            writeln!(stdout)?;
        }
        Format::HumanReadable if !asked.is_empty() => {
            let values: Vec<SecretString> = found
                .into_iter()
                .map(|field| shown_value(&info, field))
                .collect();
            write_csv(&mut stdout, &values)?;
        }
        Format::HumanReadable => {
            writeln!(stdout, "ID:       {}", printable(&info.id))?;
            writeln!(stdout, "Title:    {}", printable(&info.title))?;
            writeln!(
                stdout,
                "Vault:    {} ({})",
                printable(&info.vault.name),
                printable(&info.vault.id)
            )?;
            writeln!(stdout, "Category: {}", printable(&info.category))?;
            writeln!(stdout, "Fields:")?;
            for field in found {
                write!(stdout, "  {}: ", printable(&path_of(&field)))?;
                write_value(&mut stdout, &shown_value(&info, field))?;
                writeln!(stdout)?;
            }
        }
    }
    Ok(())
}

fn shown_value(info: &OpItemInfo, field: OpField) -> SecretString {
    match field.value {
        Some(value) => value.into_secret(),
        None => SecretString::from(format!(
            "[use 'op item get {} --reveal' to reveal]",
            info.id
        )),
    }
}

fn json_field(info: &OpItemInfo, field: &OpField) -> anyhow::Result<serde_json::Value> {
    let mut shown = serde_json::json!({
        "id": field.id,
        "type": field.kind,
        "label": field.label,
        "reference": format!("op://{}/{}/{}", info.vault.name, info.title, path_of(field)),
    });
    if let Some(purpose) = &field.purpose {
        shown["purpose"] = purpose.clone().into();
    }
    if let Some(section) = &field.section {
        shown["section"] = serde_json::json!({ "id": section.id, "label": section.name });
    }
    if let Some(value) = &field.value {
        shown["value"] = serde_json::to_value(value)?;
    }
    Ok(shown)
}

pub async fn list_items(vault: Option<&str>, format: Format) -> anyhow::Result<()> {
    let items: Vec<OpItemInfo> = ask_items()
        .await?
        .into_iter()
        .filter(|item| vault.is_none_or(|wanted| named(&item.vault, wanted)))
        .collect();
    note(
        "only items registered with CredShim are listed (credshim docs onepassword#registering-an-item)",
    )?;
    let mut stdout = std::io::stdout();
    if format == Format::Json {
        let shown: Vec<serde_json::Value> = items
            .iter()
            .map(|item| {
                serde_json::json!({
                    "id": item.id,
                    "title": item.title,
                    "vault": item.vault,
                    "category": item.category,
                })
            })
            .collect();
        writeln!(stdout, "{}", serde_json::to_string_pretty(&shown)?)?;
        return Ok(());
    }
    writeln!(stdout, "{:<28}{:<40}VAULT", "ID", "TITLE")?;
    for item in items {
        writeln!(
            stdout,
            "{:<28}{:<40}{}",
            printable(&item.id),
            printable(&item.title),
            printable(&item.vault.name)
        )?;
    }
    Ok(())
}

pub async fn list_vaults(format: Format) -> anyhow::Result<()> {
    let mut vaults: Vec<OpName> = Vec::new();
    for item in ask_items().await? {
        if !vaults.contains(&item.vault) {
            vaults.push(item.vault);
        }
    }
    let mut stdout = std::io::stdout();
    if format == Format::Json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&vaults)?)?;
        return Ok(());
    }
    writeln!(stdout, "{:<28}NAME", "ID")?;
    for vault in vaults {
        writeln!(
            stdout,
            "{:<28}{}",
            printable(&vault.id),
            printable(&vault.name)
        )?;
    }
    Ok(())
}

pub fn whoami() -> anyhow::Result<()> {
    writeln!(
        std::io::stdout(),
        "CredShim answers in place of 1Password: it serves the items the admin registered (op item list) and records each read"
    )?;
    Ok(())
}
