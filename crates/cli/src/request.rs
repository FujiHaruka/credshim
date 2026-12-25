use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use credshim_aws::sso::LoginRequestState;
use credshim_mitm::{Handover, ViewAnswer, ViewRequest, ask_view};
use secrecy::SecretString;

use crate::changes::{MAX_NOTE_CHARS, MAX_PROPOSAL_BYTES, write_through_links};
use crate::preset;
use crate::terminal::printable_lines;

pub struct Add<'a> {
    pub preset: &'a str,
    pub name: Option<&'a str>,
    pub from: Option<&'a Path>,
    pub var: Option<&'a str>,
    pub socket: Option<PathBuf>,
    pub config: Option<PathBuf>,
}

struct EnvLine {
    index: usize,
    export: bool,
    quote: Option<char>,
}

pub async fn add(options: Add<'_>) -> anyhow::Result<()> {
    let preset = preset::http_preset(options.preset).with_context(|| {
        format!(
            "{:?} is not a preset the developer user can add; these are: {}",
            options.preset,
            preset::http_preset_names()
        )
    })?;
    let name = options.name.unwrap_or(preset.name);
    let socket =
        crate::dashboard::view_socket(options.socket.as_deref(), options.config.as_deref())?;
    let (value, imported, source) = match options.from {
        Some(file) => {
            let var = options.var.unwrap_or(preset.env());
            let (value, line) = read_env_value(file, var)?;
            (value, true, Some((file, var, line)))
        }
        None => {
            if !std::io::stdin().is_terminal() {
                bail!(
                    "`credshim add` takes the key from a person typing at a terminal (stdin is not a TTY); ask the person to run: credshim add {}{}",
                    preset.name,
                    options
                        .name
                        .map(|name| format!(" --name {}", crate::handoff::shell_word(name)))
                        .unwrap_or_default()
                );
            }
            let value = crate::prompt_masked(&format!(
                "new {} key for {name} (create one at the provider for CredShim): ",
                preset.name
            ))
            .context("could not read the key from the terminal")?;
            (crate::non_empty_value(name, value)?, false, None)
        }
    };
    let request = ViewRequest::Add {
        preset: preset.name.to_string(),
        name: options.name.map(str::to_string),
        value: Handover::new(value),
        imported,
    };
    let answer = ask_view(&socket, &request).await.with_context(|| {
        format!(
            "could not use the view socket {}; is the proxy running with [view] socket?",
            socket.display()
        )
    })?;
    let (name, env, dummy, notes) = match answer {
        ViewAnswer::Added {
            name,
            env,
            dummy,
            notes,
        } => (name, env, dummy, notes),
        ViewAnswer::Error { error } => bail!("the proxy refused: {error}"),
        _ => bail!("the proxy gave an unexpected answer; is it older than this credshim?"),
    };
    let mut stdout = std::io::stdout();
    match &env {
        Some(env) => writeln!(stdout, "{env}='{dummy}'")?,
        None => writeln!(stdout, "# dummy for {name}: {dummy}")?,
    }
    let mut stderr = std::io::stderr();
    writeln!(stderr, "credshim: added rule {name}")?;
    if let Some((file, var, line)) = source {
        replace_env_value(file, &line, var, &dummy)?;
        writeln!(
            stderr,
            "credshim: {var} in {} now holds the dummy",
            file.display()
        )?;
    }
    for note in notes {
        writeln!(stderr, "credshim: {}", printable_lines(&note))?;
    }
    Ok(())
}

fn read_env_value(file: &Path, var: &str) -> anyhow::Result<(SecretString, EnvLine)> {
    let text = std::fs::read_to_string(file)
        .with_context(|| format!("could not read {}", file.display()))?;
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        let (export, rest) = match trimmed.strip_prefix("export ") {
            Some(rest) => (true, rest.trim_start()),
            None => (false, trimmed),
        };
        let Some(raw) = rest
            .strip_prefix(var)
            .and_then(|after| after.trim_start().strip_prefix('='))
        else {
            continue;
        };
        found.push((index, export, raw));
    }
    let (index, export, raw) = match found.as_slice() {
        [] => bail!(
            "{} has no line that sets {var}; name the variable with --var",
            file.display()
        ),
        [only] => *only,
        several => bail!(
            "{} sets {var} on lines {}; leave only the line with the key in use",
            file.display(),
            several
                .iter()
                .map(|(index, _, _)| (index + 1).to_string())
                .collect::<Vec<_>>()
                .join(" and ")
        ),
    };
    let (quote, value) =
        env_value(raw).with_context(|| format!("could not read {var} in {}", file.display()))?;
    if value.is_empty() {
        bail!("{var} in {} is empty", file.display());
    }
    if value.contains("credshim") {
        bail!(
            "{var} in {} holds a CredShim dummy already, not a real key",
            file.display()
        );
    }
    Ok((
        SecretString::from(value.to_string()),
        EnvLine {
            index,
            export,
            quote,
        },
    ))
}

fn env_value(raw: &str) -> anyhow::Result<(Option<char>, &str)> {
    let trimmed = raw.trim();
    if let Some(quote @ ('\'' | '"')) = trimmed.chars().next() {
        let (value, rest) = trimmed[1..]
            .split_once(quote)
            .context("its quote is not closed")?;
        let end = comment_start(rest).unwrap_or(rest.len());
        if !rest[..end].trim().is_empty() {
            bail!("it has text after its closing quote");
        }
        return Ok((Some(quote), value));
    }
    let end = comment_start(raw).unwrap_or(raw.len());
    Ok((None, raw[..end].trim()))
}

fn comment_start(raw: &str) -> Option<usize> {
    raw.char_indices()
        .find(|(at, c)| c.is_whitespace() && raw[at + c.len_utf8()..].starts_with('#'))
        .map(|(at, _)| at)
}

fn replace_env_value(file: &Path, line: &EnvLine, var: &str, dummy: &str) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(file)
        .with_context(|| format!("could not read {}", file.display()))?;
    let quote = line.quote.map(String::from).unwrap_or_default();
    let export = if line.export { "export " } else { "" };
    let mut out = String::with_capacity(text.len());
    for (index, current) in text.split_inclusive('\n').enumerate() {
        if index == line.index {
            let ending = if current.ends_with("\r\n") {
                "\r\n"
            } else if current.ends_with('\n') {
                "\n"
            } else {
                ""
            };
            out.push_str(&format!("{export}{var}={quote}{dummy}{quote}{ending}"));
        } else {
            out.push_str(current);
        }
    }
    write_through_links(file, out.as_bytes())
}

pub async fn propose(
    file: &Path,
    note: Option<&str>,
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(file)
        .with_context(|| format!("could not read {}", file.display()))?;
    if text.len() > MAX_PROPOSAL_BYTES {
        bail!("a proposal may be at most {MAX_PROPOSAL_BYTES} bytes");
    }
    if note.is_some_and(|note| note.chars().count() > MAX_NOTE_CHARS) {
        bail!("the note may be at most {MAX_NOTE_CHARS} characters");
    }
    let socket = crate::dashboard::view_socket(socket.as_deref(), config.as_deref())?;
    let request = ViewRequest::Propose {
        text,
        note: note.map(str::to_string),
    };
    let answer = ask_view(&socket, &request).await.with_context(|| {
        format!(
            "could not use the view socket {}; is the proxy running with [view] socket?",
            socket.display()
        )
    })?;
    match answer {
        ViewAnswer::Proposed {
            id,
            summary,
            review,
        } => {
            write!(
                std::io::stdout(),
                "{}",
                printable_lines(&format!(
                    "Proposal {id} is waiting for the admin. The proxy keeps its own copy, so changing {} now does not change it.\n\n{summary}\nTo apply it, a person with admin access runs this in an admin session; it shows the same list, asks for any new secret, applies it and reloads:\n  {review}\n",
                    file.display()
                ))
            )?;
            Ok(())
        }
        ViewAnswer::Error { error } => bail!("the proxy refused: {error}"),
        _ => bail!("the proxy gave an unexpected answer; is it older than this credshim?"),
    }
}

pub async fn keys(socket: &Path) -> anyhow::Result<String> {
    match ask_view(socket, &ViewRequest::Keys)
        .await
        .with_context(|| format!("could not use the view socket {}", socket.display()))?
    {
        ViewAnswer::Keys { keys } => Ok(keys),
        ViewAnswer::Error { error } => bail!("the proxy refused: {error}"),
        _ => bail!("the proxy gave an unexpected answer; is it older than this credshim?"),
    }
}

pub const SSO_REQUEST_TOPIC: &str = "aws#letting-agents-ask-for-a-login";
const SSO_POLL: std::time::Duration = std::time::Duration::from_secs(2);

pub async fn sso_login(
    session: &str,
    wait: bool,
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
) -> anyhow::Result<()> {
    let socket = crate::dashboard::view_socket(socket.as_deref(), config.as_deref())?;
    let ask = |start: bool| {
        let socket = socket.clone();
        let request = ViewRequest::SsoLogin {
            session: session.to_string(),
            start,
        };
        async move {
            ask_view(&socket, &request).await.with_context(|| {
                format!(
                    "could not use the view socket {}; is the proxy running with [view] socket?",
                    socket.display()
                )
            })
        }
    };
    let mut stderr = std::io::stderr();
    let mut answer = ask(true).await?;
    let mut told = false;
    loop {
        let ViewAnswer::SsoLogin {
            state,
            expires_in,
            reason,
            ..
        } = answer
        else {
            return Err(view_error(answer));
        };
        match state {
            LoginRequestState::LoggedIn => {
                writeln!(
                    stderr,
                    "AWS SSO session {session} is logged in; retry the AWS request"
                )?;
                return Ok(());
            }
            LoginRequestState::Pending if !told => {
                let minutes = expires_in.unwrap_or(0).div_ceil(60);
                writeln!(
                    stderr,
                    "{}",
                    printable_lines(&format!(
                        "Asked for a login to AWS SSO session {session}. Tell the person: allow it on your phone from the ntfy notification within {minutes} minutes, after checking that the AWS page shows the code in that notification."
                    ))
                )?;
                if !wait {
                    writeln!(
                        stderr,
                        "To wait until it is allowed: credshim aws sso request {} --wait",
                        crate::handoff::shell_word(session)
                    )?;
                    return Ok(());
                }
                told = true;
            }
            LoginRequestState::Pending => {}
            LoginRequestState::Failed => {
                bail!(
                    "the login to AWS SSO session {session} did not finish: {}",
                    printable_lines(reason.as_deref().unwrap_or("no reason was given"))
                );
            }
            LoginRequestState::NotRequested => {
                bail!(
                    "the login to AWS SSO session {session} was not allowed before it expired; ask again"
                );
            }
        }
        tokio::time::sleep(SSO_POLL).await;
        answer = ask(false).await?;
    }
}

fn view_error(answer: ViewAnswer) -> anyhow::Error {
    match answer {
        ViewAnswer::Error { error } => anyhow::anyhow!("{}", printable_lines(&error)),
        other => anyhow::anyhow!("the proxy gave an unexpected answer: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(contents: &str, var: &str, dummy: &str) -> anyhow::Result<String> {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".env");
        std::fs::write(&file, contents).unwrap();
        let (_, line) = read_env_value(&file, var)?;
        replace_env_value(&file, &line, var, dummy)?;
        Ok(std::fs::read_to_string(&file).unwrap())
    }

    #[test]
    fn only_the_line_of_the_variable_changes_and_keeps_its_quotes() {
        for (before, after) in [
            ("A=1\nKEY=real\nB=2\n", "A=1\nKEY=dummy\nB=2\n"),
            ("KEY='real'\n", "KEY='dummy'\n"),
            ("export KEY=\"real\"\r\nB=2", "export KEY=\"dummy\"\r\nB=2"),
            (
                "KEY_OTHER=x\nKEY = real # comment\n",
                "KEY_OTHER=x\nKEY=dummy\n",
            ),
            ("KEY=real", "KEY=dummy"),
            ("KEY='real' # comment\n", "KEY='dummy'\n"),
            ("KEY=\"real\"\t# it's old\n", "KEY=\"dummy\"\n"),
            ("KEY=real\t# comment\n", "KEY=dummy\n"),
        ] {
            assert_eq!(
                roundtrip(before, "KEY", "dummy").unwrap(),
                after,
                "{before:?}"
            );
        }
    }

    #[test]
    fn the_key_is_read_without_its_quotes_and_comment() {
        for (raw, value) in [
            ("'real' # comment", "real"),
            ("\"real\"\t# it's old", "real"),
            ("real\t# comment", "real"),
            (" real#1 ", "real#1"),
            ("real", "real"),
        ] {
            assert_eq!(env_value(raw).unwrap().1, value, "{raw:?}");
        }
    }

    #[test]
    fn a_missing_empty_or_dummy_value_is_refused() {
        for (contents, expected) in [
            ("OTHER=1\n", "has no line that sets KEY"),
            ("KEY=\n", "KEY in"),
            ("KEY=''\n", "is empty"),
            ("KEY=sk-credshim-openai-x\n", "holds a CredShim dummy"),
            ("KEY= # the key goes here\n", "is empty"),
            ("KEY='real\n", "is not closed"),
            ("KEY='re'al\n", "text after its closing quote"),
            ("KEY=old\nA=1\nexport KEY=new\n", "on lines 1 and 3"),
        ] {
            let err = roundtrip(contents, "KEY", "dummy").unwrap_err();
            assert!(format!("{err:#}").contains(expected), "{err:#}");
        }
    }
}
