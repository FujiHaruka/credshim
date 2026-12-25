mod common;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use common::{Running, credshim, openai_rule, output, spawn_run, store_secret, write_config};
use credshim_mitm::{Handover, ViewAnswer, ViewRequest, ask_view};
use credshim_secrets::SecretStore;
use credshim_testkit::fake_secret;

const ECHO_DUMMY: &str = "sk-credshim-echo-0123456789abcdefghij";

struct Proxy {
    running: Running,
    config: String,
    socket: PathBuf,
}

async fn start(home: &Path, extra: &str) -> Proxy {
    let ca = home.join("ca").display().to_string();
    assert!(
        output(home, &["ca", "init", "--dir", &ca])
            .await
            .status
            .success()
    );
    let socket = home.join("view.sock");
    let config = write_config(
        home,
        &format!(
            "[audit]\npath = \"{}\"\n\n[view]\nsocket = \"{}\"\n{extra}",
            home.join("audit.jsonl").display(),
            socket.display(),
        ),
    );
    let running = spawn_run(home, &["--listen", "127.0.0.1:0", "--config", &config]).await;
    Proxy {
        running,
        config,
        socket,
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn stored(home: &Path, name: &str) -> Option<String> {
    use secrecy::ExposeSecret;
    credshim_secrets::AgeFileStore::new(home.join("secrets.age"), None)
        .get(name)
        .unwrap()
        .map(|value| value.expose_secret().to_string())
}

async fn overview(socket: &Path) -> (serde_json::Value, serde_json::Value) {
    match ask_view(socket, &ViewRequest::Overview).await.unwrap() {
        ViewAnswer::Overview {
            policy, proposals, ..
        } => (policy, proposals),
        other => panic!("{other:?}"),
    }
}

fn entry<'a>(policy: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    policy
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
}

async fn wait_for_audit(home: &Path, needle: &str) -> String {
    for _ in 0..200 {
        let log = std::fs::read_to_string(home.join("audit.jsonl")).unwrap_or_default();
        if log.contains(needle) {
            return log;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the audit log never had {needle:?}");
}

fn terminal_with(input: &str) -> (std::fs::File, std::fs::File) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    let mut master = std::fs::File::from(master);
    master.write_all(input.as_bytes()).unwrap();
    (master, slave)
}

#[tokio::test]
async fn a_key_from_an_env_file_becomes_a_rule_in_use_and_the_file_gets_the_dummy() {
    let home = tempfile::tempdir().unwrap();
    let proxy = start(home.path(), "").await;
    let real = fake_secret("env-file-openai");
    let env_file = home.path().join("project.env");
    std::fs::write(
        &env_file,
        format!("# app\nexport OPENAI_API_KEY=\"{real}\"\nOTHER=1\n"),
    )
    .unwrap();

    let added = credshim(home.path())
        .args([
            "add",
            "openai",
            "--from-env-file",
            env_file.to_str().unwrap(),
            "--config",
            &proxy.config,
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();

    assert!(added.status.success(), "{}", text(&added.stderr));
    let stdout = text(&added.stdout);
    let dummy = stdout
        .trim()
        .strip_prefix("OPENAI_API_KEY='")
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or_else(|| panic!("{stdout}"))
        .to_string();
    assert!(dummy.starts_with("sk-credshim-openai-"), "{dummy}");
    assert_eq!(
        std::fs::read_to_string(&env_file).unwrap(),
        format!("# app\nexport OPENAI_API_KEY=\"{dummy}\"\nOTHER=1\n")
    );
    assert_eq!(
        stored(home.path(), "openai").as_deref(),
        Some(real.as_str())
    );
    let config = std::fs::read_to_string(&proxy.config).unwrap();
    assert!(config.contains("with `credshim add openai`"), "{config}");
    assert!(config.contains("host = \"api.openai.com\""), "{config}");
    let stderr = text(&added.stderr);
    assert!(stderr.contains("credshim: added rule openai"), "{stderr}");
    assert!(stderr.contains("treat it as seen"), "{stderr}");

    let (policy, _) = overview(&proxy.socket).await;
    let rule = entry(&policy, "openai").expect("the running proxy has the rule");
    let details = rule["details"].to_string();
    assert!(
        details.contains("!! replace it with a new key"),
        "{details}"
    );

    let keys = credshim(home.path())
        .args(["env", "--keys"])
        .env("CREDSHIM_VIEW_SOCKET", &proxy.socket)
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(keys.status.success(), "{}", text(&keys.stderr));
    assert!(
        text(&keys.stdout).contains(&format!("OPENAI_API_KEY='{dummy}'")),
        "{}",
        text(&keys.stdout)
    );

    let log = wait_for_audit(home.path(), "\"decision\":\"add\"").await;
    for seen in [
        log,
        stdout,
        stderr,
        config,
        proxy.running.stderr.lock().unwrap().clone(),
    ] {
        assert!(!seen.contains(&real), "the key leaked: {seen}");
    }
}

#[tokio::test]
async fn a_key_typed_by_the_developer_is_stored_without_a_mark() {
    let home = tempfile::tempdir().unwrap();
    let proxy = start(home.path(), "").await;
    let real = fake_secret("typed-anthropic");

    let answer = ask_view(
        &proxy.socket,
        &ViewRequest::Add {
            preset: "anthropic".to_string(),
            name: Some("claude".to_string()),
            value: Handover::new(secrecy::SecretString::from(real.clone())),
            imported: false,
        },
    )
    .await
    .unwrap();

    match answer {
        ViewAnswer::Added {
            name, env, notes, ..
        } => {
            assert_eq!(name, "claude");
            assert_eq!(env.as_deref(), Some("ANTHROPIC_API_KEY"));
            assert!(!notes.iter().any(|note| note.contains("seen")), "{notes:?}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        stored(home.path(), "claude").as_deref(),
        Some(real.as_str())
    );
    let (policy, _) = overview(&proxy.socket).await;
    let rule = entry(&policy, "claude").expect("the running proxy has the rule");
    assert!(!rule["details"].to_string().contains("!!"), "{rule}");
    assert!(
        !proxy.running.stderr.lock().unwrap().contains(&real),
        "the key leaked"
    );
}

#[tokio::test]
async fn the_developer_cannot_replace_a_secret_reuse_a_name_or_add_other_rules() {
    let home = tempfile::tempdir().unwrap();
    let kept = fake_secret("kept");
    store_secret(home.path(), "gemini", &kept);
    store_secret(home.path(), "openai", &fake_secret("openai"));
    let proxy = start(
        home.path(),
        &format!("\n{}", openai_rule("api.openai.com", 443)),
    )
    .await;
    let config_before = std::fs::read_to_string(&proxy.config).unwrap();
    let add = |preset: &str, name: Option<&str>| ViewRequest::Add {
        preset: preset.to_string(),
        name: name.map(str::to_string),
        value: Handover::new(secrecy::SecretString::from(fake_secret("attempt"))),
        imported: false,
    };

    for (request, expected) in [
        (add("gemini", None), "is stored already"),
        (add("openai", None), "already uses the name \"openai\""),
        (
            add("github", Some("openai")),
            "already uses the name \"openai\"",
        ),
        (add("aws", None), "not a preset the developer user can add"),
        (add("github", Some("../x")), "must be non-empty"),
        (
            add("github", Some("credshim-aws-sso-later")),
            "kept for CredShim's own secrets",
        ),
    ] {
        match ask_view(&proxy.socket, &request).await.unwrap() {
            ViewAnswer::Error { error } => assert!(error.contains(expected), "{error}"),
            other => panic!("{other:?}"),
        }
    }

    assert_eq!(
        stored(home.path(), "gemini").as_deref(),
        Some(kept.as_str())
    );
    assert_eq!(
        std::fs::read_to_string(&proxy.config).unwrap(),
        config_before
    );
}

#[tokio::test]
async fn the_admin_can_turn_developer_adds_off() {
    let home = tempfile::tempdir().unwrap();
    let proxy = start(home.path(), "developer_adds = false\n").await;

    let answer = ask_view(
        &proxy.socket,
        &ViewRequest::Add {
            preset: "openai".to_string(),
            name: None,
            value: Handover::new(secrecy::SecretString::from(fake_secret("off"))),
            imported: false,
        },
    )
    .await
    .unwrap();

    match answer {
        ViewAnswer::Error { error } => {
            assert!(error.contains("[view] developer_adds = false"), "{error}");
            assert!(error.contains("credshim propose"), "{error}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(stored(home.path(), "openai"), None);
}

#[tokio::test]
async fn add_without_a_terminal_names_the_command_for_the_person() {
    let home = tempfile::tempdir().unwrap();
    let proxy = start(home.path(), "").await;

    let added = output(home.path(), &["add", "openai", "--config", &proxy.config]).await;

    assert!(!added.status.success());
    let stderr = text(&added.stderr);
    assert!(
        stderr.contains("ask the person to run: credshim add openai\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains("docs: credshim docs configuration#adding-a-preset-yourself"),
        "{stderr}"
    );
}

fn echo_rule() -> String {
    format!(
        "[[rule]]\nname = \"echo\"\nhost = \"echo.example.com\"\nsecret = \"echo\"\ndummy = \"{ECHO_DUMMY}\"\ninject = {{ header = \"authorization\" }}\n"
    )
}

fn proposal_id(stdout: &str) -> String {
    stdout
        .strip_prefix("Proposal ")
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("{stdout}"))
        .to_string()
}

#[tokio::test]
async fn a_proposal_is_kept_by_the_proxy_and_applied_by_the_admin_with_one_command() {
    let home = tempfile::tempdir().unwrap();
    store_secret(home.path(), "openai", &fake_secret("openai"));
    store_secret(home.path(), "echo", &fake_secret("echo"));
    let proxy = start(
        home.path(),
        &format!(
            "\n# the team's key\n{}limits = {{ per_minute = 5 }}\n",
            openai_rule("api.openai.com", 443)
        ),
    )
    .await;
    let draft = home.path().join("draft.toml");
    std::fs::write(
        &draft,
        format!(
            "{}allow_paths = [\"/v1/models\"]\n\n{}",
            openai_rule("api.openai.com", 443),
            echo_rule()
        ),
    )
    .unwrap();

    let proposed = output(
        home.path(),
        &[
            "propose",
            draft.to_str().unwrap(),
            "--note",
            "the app lists models",
            "--config",
            &proxy.config,
        ],
    )
    .await;

    assert!(proposed.status.success(), "{}", text(&proposed.stderr));
    let stdout = text(&proposed.stdout);
    let id = proposal_id(&stdout);
    assert!(stdout.contains("!! host not from a preset"), "{stdout}");
    assert!(
        stdout.contains("It replaces what the config has now for: rule \"openai\""),
        "{stdout}"
    );
    assert!(stdout.contains(&format!(" review {id}\n")), "{stdout}");
    std::fs::write(&draft, "[[rule]]\nname = \"swapped\"\n").unwrap();
    let (_, proposals) = overview(&proxy.socket).await;
    assert_eq!(proposals[0]["id"], id.as_str());
    assert_eq!(proposals[0]["note"], "the app lists models");
    wait_for_audit(home.path(), "\"decision\":\"propose\"").await;

    let listed = output(home.path(), &["review", "--config", &proxy.config]).await;
    assert!(
        text(&listed.stdout).contains(&format!("{id}  ")),
        "{}",
        text(&listed.stdout)
    );
    let config_before = std::fs::read_to_string(&proxy.config).unwrap();
    let unconfirmed = output(home.path(), &["review", &id, "--config", &proxy.config]).await;
    assert!(!unconfirmed.status.success());
    assert!(
        text(&unconfirmed.stderr).contains("stdin is not a TTY"),
        "{}",
        text(&unconfirmed.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&proxy.config).unwrap(),
        config_before
    );

    let (_master, tty) = terminal_with("y\n");
    let applied = credshim(home.path())
        .args(["review", &id, "--config", &proxy.config])
        .stdin(Stdio::from(tty))
        .output()
        .await
        .unwrap();

    assert!(applied.status.success(), "{}", text(&applied.stderr));
    let shown = text(&applied.stdout);
    assert!(shown.contains("the app lists models"), "{shown}");
    assert!(
        shown.contains("What those are now:\n  rule \"openai\""),
        "{shown}"
    );
    assert!(
        text(&applied.stderr).contains(&format!("applied proposal {id}")),
        "{}",
        text(&applied.stderr)
    );
    let config = std::fs::read_to_string(&proxy.config).unwrap();
    assert!(config.contains("# the team's key"), "{config}");
    assert!(
        config.contains("allow_paths = [\"/v1/models\"]"),
        "{config}"
    );
    assert!(!config.contains("per_minute"), "{config}");
    assert!(config.contains("name = \"echo\""), "{config}");
    assert!(!config.contains("swapped"), "{config}");
    assert_eq!(config.matches("name = \"openai\"").count(), 1, "{config}");
    let audit = wait_for_audit(home.path(), "\"decision\":\"apply\"").await;
    assert!(audit.contains(&id), "{audit}");

    let pid = rustix::process::Pid::from_raw(proxy.running.child.id().unwrap() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::HUP).unwrap();
    proxy.running.wait_for_stderr("reloaded config").await;
    let (policy, proposals) = overview(&proxy.socket).await;
    assert!(entry(&policy, "echo").is_some(), "{policy}");
    assert_eq!(proposals, serde_json::json!([]));
}

#[tokio::test]
async fn a_proposal_may_touch_only_the_rules_and_must_load() {
    let home = tempfile::tempdir().unwrap();
    store_secret(home.path(), "openai", &fake_secret("openai"));
    let proxy = start(
        home.path(),
        &format!("\n{}", openai_rule("api.openai.com", 443)),
    )
    .await;
    let propose = |text: &str| ViewRequest::Propose {
        text: text.to_string(),
        note: None,
    };

    for (request, expected) in [
        (
            propose("[view]\nclient_uids = [0]\n"),
            "[view] is for the admin",
        ),
        (
            propose(
                "[[rule]]\nname = \"bad\"\nhost = \"x.example\"\nsecret = \"bad\"\ndummy = \"short\"\ninject = { header = \"authorization\" }\n",
            ),
            "the proposal cannot be applied",
        ),
        (propose("[[rule]]\nhost = \"x\"\n"), "has no name"),
        (propose(""), "no sections"),
        (
            propose(&format!("{}\n{}", echo_rule(), echo_rule())),
            "two [[rule]] named \"echo\"",
        ),
    ] {
        match ask_view(&proxy.socket, &request).await.unwrap() {
            ViewAnswer::Error { error } => assert!(error.contains(expected), "{error}"),
            other => panic!("{other:?}"),
        }
    }

    for _ in 0..20 {
        match ask_view(&proxy.socket, &propose(&echo_rule()))
            .await
            .unwrap()
        {
            ViewAnswer::Proposed { .. } => {}
            other => panic!("{other:?}"),
        }
    }
    match ask_view(&proxy.socket, &propose(&echo_rule()))
        .await
        .unwrap()
    {
        ViewAnswer::Error { error } => {
            assert!(error.contains("20 proposals are waiting"), "{error}")
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_rejected_proposal_is_gone_and_nothing_changed() {
    let home = tempfile::tempdir().unwrap();
    let proxy = start(home.path(), "").await;
    let id = match ask_view(
        &proxy.socket,
        &ViewRequest::Propose {
            text: echo_rule(),
            note: None,
        },
    )
    .await
    .unwrap()
    {
        ViewAnswer::Proposed { id, .. } => id,
        other => panic!("{other:?}"),
    };
    let config_before = std::fs::read_to_string(&proxy.config).unwrap();

    let rejected = output(
        home.path(),
        &["review", &id, "--reject", "--config", &proxy.config],
    )
    .await;

    assert!(rejected.status.success(), "{}", text(&rejected.stderr));
    assert_eq!(
        std::fs::read_to_string(&proxy.config).unwrap(),
        config_before
    );
    let (_, proposals) = overview(&proxy.socket).await;
    assert_eq!(proposals, serde_json::json!([]));
    let missing = output(home.path(), &["review", &id, "--config", &proxy.config]).await;
    assert!(
        text(&missing.stderr).contains(&format!("there is no proposal {id}")),
        "{}",
        text(&missing.stderr)
    );
}

#[tokio::test]
async fn a_symlinked_env_file_and_config_are_changed_where_they_are_kept() {
    let home = tempfile::tempdir().unwrap();
    let kept = home.path().join("kept");
    std::fs::create_dir(&kept).unwrap();
    let proxy = start(home.path(), "").await;
    let config = Path::new(&proxy.config);
    std::fs::rename(config, kept.join("credshim.toml")).unwrap();
    std::os::unix::fs::symlink("kept/credshim.toml", config).unwrap();
    let real = fake_secret("linked-openai");
    std::fs::write(kept.join("env"), format!("OPENAI_API_KEY={real}\n")).unwrap();
    let env_file = home.path().join(".env");
    std::os::unix::fs::symlink("kept/env", &env_file).unwrap();

    let added = output(
        home.path(),
        &[
            "add",
            "openai",
            "--from-env-file",
            env_file.to_str().unwrap(),
            "--config",
            &proxy.config,
        ],
    )
    .await;

    assert!(added.status.success(), "{}", text(&added.stderr));
    let env = std::fs::read_to_string(kept.join("env")).unwrap();
    assert!(!env.contains(&real), "the real key stays in the file");
    assert!(env.contains("sk-credshim-openai-"), "{env}");
    assert!(env_file.is_symlink());
    assert!(config.is_symlink());
    let kept_config = std::fs::read_to_string(kept.join("credshim.toml")).unwrap();
    assert!(
        kept_config.contains("host = \"api.openai.com\""),
        "{kept_config}"
    );
}

#[tokio::test]
async fn an_applied_proposal_names_the_sections_that_need_a_restart() {
    let home = tempfile::tempdir().unwrap();
    let proxy = start(home.path(), "").await;
    let draft = home.path().join("draft.toml");
    let preset = output(home.path(), &["preset", "github-ssh"]).await;
    std::fs::write(&draft, &preset.stdout).unwrap();
    let proposed = output(
        home.path(),
        &[
            "propose",
            draft.to_str().unwrap(),
            "--config",
            &proxy.config,
        ],
    )
    .await;
    assert!(proposed.status.success(), "{}", text(&proposed.stderr));
    let id = proposal_id(&text(&proposed.stdout));

    let (_master, tty) = terminal_with("y\n");
    let applied = credshim(home.path())
        .args(["review", &id, "--config", &proxy.config])
        .stdin(Stdio::from(tty))
        .output()
        .await
        .unwrap();

    let stderr = text(&applied.stderr);
    assert!(applied.status.success(), "{stderr}");
    assert!(
        stderr.contains("apply only after a restart") && stderr.contains("ssh_key"),
        "{stderr}"
    );
}
