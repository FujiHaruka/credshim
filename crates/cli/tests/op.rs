mod common;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use common::{Running, credshim, output, spawn_run, write_config};
use credshim_mitm::{OpReadRequest, ViewAnswer, ViewRequest, ask_view};
use credshim_testkit::fake_secret;

const ITEM: &str = "[[op_item]]\nname = \"deploy\"\nitem = \"op://Example/Deploy key\"\n";

struct Setup {
    home: tempfile::TempDir,
    config: String,
    socket: PathBuf,
    op: PathBuf,
    real: String,
}

struct Proxy {
    setup: Setup,
    running: Running,
}

impl std::ops::Deref for Proxy {
    type Target = Setup;

    fn deref(&self) -> &Setup {
        &self.setup
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl Setup {
    async fn new(items: &str, audit: bool) -> Self {
        let home = tempfile::tempdir().unwrap();
        let ca = home.path().join("ca").display().to_string();
        assert!(
            output(home.path(), &["ca", "init", "--dir", &ca])
                .await
                .status
                .success()
        );
        let socket = home.path().join("view.sock");
        let audit = if audit {
            format!(
                "[audit]\npath = \"{}\"\n\n",
                home.path().join("audit.jsonl").display()
            )
        } else {
            String::new()
        };
        let config = write_config(
            home.path(),
            &format!(
                "{audit}[view]\nsocket = \"{}\"\n\n{items}",
                socket.display()
            ),
        );
        let real = fake_secret("op-password");
        let bin = home.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let op = bin.join("op");
        let setup = Self {
            home,
            config,
            socket,
            op,
            real,
        };
        setup.one_password_has("Example", "USER_CREATED");
        setup
    }

    fn one_password_has(&self, vault: &str, kind: &str) {
        let item = serde_json::json!({
            "id": "itemid", "title": "Deploy key", "category": "LOGIN",
            "vault": {"id": "vaultid", "name": vault},
            "fields": [
                {"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "deploy"},
                {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": self.real},
            ],
        });
        let vault = serde_json::json!({"id": "vaultid", "name": vault, "type": kind});
        std::fs::write(
            &self.op,
            format!(
                "#!/bin/sh\ncase \"$1 $2\" in\n'item get') cat <<'EOF'\n{item}\nEOF\n;;\n'vault get') cat <<'EOF'\n{vault}\nEOF\n;;\n*) exit 1;;\nesac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&self.op, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    async fn import(&self, typed: &str) -> Output {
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
        master.write_all(typed.as_bytes()).unwrap();
        credshim(self.home.path())
            .args(["op", "import", "--all", "--op"])
            .arg(&self.op)
            .args(["--config", &self.config])
            .stdin(Stdio::from(slave))
            .output()
            .await
            .unwrap()
    }

    async fn start(self) -> Proxy {
        let running = spawn_run(
            self.home.path(),
            &["--listen", "127.0.0.1:0", "--config", &self.config],
        )
        .await;
        Proxy {
            setup: self,
            running,
        }
    }

    async fn op(&self, args: &[&str]) -> Output {
        credshim(self.home.path())
            .arg("op")
            .args(args)
            .env("CREDSHIM_VIEW_SOCKET", &self.socket)
            .current_dir(self.home.path())
            .stdin(Stdio::null())
            .output()
            .await
            .unwrap()
    }

    fn records(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.home.path().join("audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["fields"].clone())
            .filter(|fields| fields["ingress"] == "op")
            .collect()
    }

    fn last_record(&self) -> serde_json::Value {
        self.records().pop().expect("a record")
    }
}

async fn imported(items: &str) -> Proxy {
    let setup = Setup::new(items, true).await;
    let import = setup.import("").await;
    assert!(import.status.success(), "{}", text(&import.stderr));
    assert!(!text(&import.stderr).contains(&setup.real));
    setup.start().await
}

fn assert_refused(output: &Output, expected: &str) {
    let stderr = text(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains(expected), "{stderr}");
    assert!(output.stdout.is_empty(), "{}", text(&output.stdout));
}

#[tokio::test]
async fn a_registered_item_is_read_like_with_op_and_each_read_is_recorded() {
    let proxy = imported(ITEM).await;
    let real = proxy.real.clone();
    assert_eq!(proxy.last_record()["decision"], "op_import");

    for args in [
        &["read", "op://Example/Deploy key/password"][..],
        &["read", "op://vaultid/itemid/password"],
        &["item", "get", "itemid", "--fields", "password", "--reveal"],
        &[
            "item",
            "get",
            "deploy KEY",
            "--vault",
            "example",
            "--fields",
            "label=password",
            "--reveal",
        ],
    ] {
        let before = proxy.records().len();
        let read = proxy.op(args).await;
        assert_eq!(
            text(&read.stdout),
            format!("{real}\n"),
            "{args:?}: {}",
            text(&read.stderr)
        );
        assert_eq!(proxy.records().len(), before + 1, "{args:?}");
        let record = proxy.last_record();
        assert_eq!(record["decision"], "op_read");
        assert_eq!(record["rules"], "deploy");
        assert_eq!(record["item"], "op://Example/Deploy key");
        assert_eq!(record["fields"], "password");
        assert!(record["by"].as_str().unwrap().starts_with("uid "));
        assert!(record["pid"].is_number());
        assert_eq!(
            std::fs::canonicalize(record["claimed_cwd"].as_str().unwrap()).unwrap(),
            std::fs::canonicalize(proxy.home.path()).unwrap()
        );
    }

    let both = proxy
        .op(&[
            "item",
            "get",
            "itemid",
            "--fields",
            "password,username",
            "--reveal",
        ])
        .await;
    assert_eq!(text(&both.stdout), format!("{real},deploy\n"));

    let file = proxy.home.path().join("key");
    let file = file.to_str().unwrap();
    let args = [
        "read",
        "-n",
        "--out-file",
        file,
        "op://Example/Deploy key/password",
    ];
    assert!(proxy.op(&args).await.status.success());
    let mut written = String::new();
    std::fs::File::open(file)
        .unwrap()
        .read_to_string(&mut written)
        .unwrap();
    assert_eq!(written, real);
    let mode = std::fs::metadata(file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_refused(&proxy.op(&args).await, "add --force");

    let log = output(proxy.home.path(), &["op", "log", "--config", &proxy.config]).await;
    let log = text(&log.stdout);
    assert!(
        log.contains("op_read     op://Example/Deploy key fields: password [deploy] by uid "),
        "{log}"
    );
    let audit = std::fs::read_to_string(proxy.home.path().join("audit.jsonl")).unwrap();
    let store = std::fs::read(proxy.home.path().join("secrets.age")).unwrap();
    for seen in [
        audit,
        log,
        text(&store),
        proxy.running.stderr.lock().unwrap().clone(),
    ] {
        assert!(!seen.contains(&real), "the value leaked: {seen}");
    }
}

#[tokio::test]
async fn concealed_values_need_reveal_and_lists_show_no_values() {
    let proxy = imported(ITEM).await;

    let shown = proxy
        .op(&["item", "get", "itemid", "--format", "json"])
        .await;
    let item: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(item["fields"][0]["value"], "deploy");
    assert_eq!(item["fields"][1]["label"], "password");
    assert!(item["fields"][1].get("value").is_none());
    assert!(text(&shown.stderr).contains("--reveal"));
    assert_eq!(proxy.last_record()["fields"], "username");

    let hidden = proxy
        .op(&["item", "get", "itemid", "--fields", "password"])
        .await;
    assert_eq!(
        text(&hidden.stdout),
        "[use 'op item get itemid --reveal' to reveal]\n"
    );

    for args in [&["item", "list"][..], &["vault", "list"], &["whoami"]] {
        let listed = proxy.op(args).await;
        assert!(listed.status.success(), "{args:?}");
        assert!(!text(&listed.stdout).contains(&proxy.real), "{args:?}");
    }
    let listed = proxy.op(&["item", "list", "--format", "json"]).await;
    let items: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(items[0]["title"], "Deploy key");
}

#[tokio::test]
async fn what_is_not_registered_or_not_imported_is_refused_and_recorded() {
    let setup = Setup::new(ITEM, true).await;
    let proxy = setup.start().await;

    let read = proxy.op(&["read", "op://Example/Other/password"]).await;
    assert_refused(&read, "is not registered with CredShim");
    assert!(text(&read.stderr).contains("credshim propose"));
    let record = proxy.last_record();
    assert_eq!(record["decision"], "deny");
    assert_eq!(record["reason"], "not_registered");
    assert_eq!(record["item"], "op://Example/Other");

    let read = proxy
        .op(&["read", "op://Example/Deploy key/password"])
        .await;
    assert_refused(&read, "op import deploy");
    assert_eq!(proxy.last_record()["reason"], "not_imported");

    let import = proxy.import("").await;
    assert!(import.status.success(), "{}", text(&import.stderr));
    let read = proxy
        .op(&["read", "op://Example/Deploy key/password"])
        .await;
    assert_eq!(text(&read.stdout), format!("{}\n", proxy.real));

    let read = proxy.op(&["read", "op://Example/Deploy key/missing"]).await;
    assert_refused(&read, "it has: username, password");
    assert_eq!(proxy.last_record()["reason"], "no_such_field");
}

#[tokio::test]
async fn only_the_fields_the_config_names_are_stored_and_served() {
    let proxy = imported(&format!("{ITEM}fields = [\"username\"]\n")).await;
    let shown = proxy.op(&["item", "get", "itemid", "--reveal"]).await;
    assert!(shown.status.success(), "{}", text(&shown.stderr));
    assert!(!text(&shown.stdout).contains(&proxy.real));
    let read = proxy
        .op(&["read", "op://Example/Deploy key/password"])
        .await;
    assert_refused(&read, "no field \"password\"");
}

#[tokio::test]
async fn switches_and_limits_stop_reads() {
    let proxy = imported(&format!("{ITEM}limits = {{ per_minute = 1 }}\n")).await;
    let args = ["read", "op://Example/Deploy key/password"];
    assert!(proxy.op(&args).await.status.success());
    assert_refused(&proxy.op(&args).await, "over its limit per_minute");
    assert_eq!(proxy.last_record()["decision"], "limited");

    let proxy = imported(&format!("{ITEM}off_by_default = true\n")).await;
    assert_refused(&proxy.op(&args).await, "enable deploy --for 30m");
    assert_eq!(proxy.last_record()["decision"], "off");
}

#[tokio::test]
async fn nothing_is_handed_out_when_the_read_cannot_be_recorded() {
    let setup = Setup::new(ITEM, false).await;
    assert!(setup.import("").await.status.success());
    let proxy = setup.start().await;
    let read = proxy
        .op(&["read", "op://Example/Deploy key/password"])
        .await;
    assert_refused(&read, "could not be recorded");

    let answer = ask_view(
        &proxy.socket,
        &ViewRequest::OpRead(OpReadRequest {
            vault: None,
            item: "itemid".to_string(),
            fields: None,
            reveal: true,
            origin: Default::default(),
        }),
    )
    .await
    .unwrap();
    assert!(matches!(answer, ViewAnswer::Error { .. }), "{answer:?}");
}

#[tokio::test]
async fn private_vaults_are_refused_and_an_employee_vault_needs_a_yes() {
    let by_id = ITEM.replace("Example/Deploy key", "vaultid/itemid");
    let setup = Setup::new(&by_id, true).await;
    for (vault, kind) in [
        ("Private", "PERSONAL"),
        ("Mine", "PERSONAL"),
        ("Example", ""),
    ] {
        setup.one_password_has(vault, kind);
        let import = setup.import("y\n").await;
        let stderr = text(&import.stderr);
        assert!(!import.status.success(), "{vault}: {stderr}");
        assert!(stderr.contains("private"), "{vault}: {stderr}");
        assert!(!stderr.contains("stored"), "{vault}: {stderr}");
    }
    setup.one_password_has("Employee", "PERSONAL");
    let declined = setup.import("n\n").await;
    assert!(!declined.status.success());
    assert!(text(&declined.stderr).contains("skipped"));
    assert!(!setup.home.path().join("secrets.age").exists());
    let accepted = setup.import("y\n").await;
    assert!(accepted.status.success(), "{}", text(&accepted.stderr));
}

#[tokio::test]
async fn agents_cannot_import_and_other_op_commands_are_refused() {
    let setup = Setup::new(ITEM, true).await;
    assert_refused(
        &setup
            .op(&["import", "deploy", "--config", &setup.config])
            .await,
        "a person runs it at a terminal",
    );
    for (args, expected) in [
        (
            &["item", "create", "--title", "x"][..],
            "only reads registered items",
        ),
        (&["run", "--", "env"], "only reads registered items"),
        (&["signin"], "without a sign-in"),
        (&["account", "list"], "without a sign-in"),
        (
            &["read", "op://Example/x/one-time?attribute=otp"],
            "not supported",
        ),
        (
            &["item", "get", "x", "--fields", "type=concealed"],
            "not supported",
        ),
    ] {
        let refused = setup.op(args).await;
        assert_refused(&refused, expected);
        assert!(
            text(&refused.stderr).contains("docs: credshim docs onepassword"),
            "{args:?}"
        );
    }
}

#[tokio::test]
async fn removed_values_are_no_longer_served() {
    let proxy = imported(ITEM).await;
    let removed = output(
        proxy.home.path(),
        &["op", "remove", "deploy", "--config", &proxy.config],
    )
    .await;
    assert!(removed.status.success(), "{}", text(&removed.stderr));
    assert_eq!(proxy.last_record()["decision"], "op_remove");
    let read = proxy
        .op(&["read", "op://Example/Deploy key/password"])
        .await;
    assert_refused(&read, "not imported");
}

#[tokio::test]
async fn an_item_is_proposed_like_a_rule_and_marked() {
    let proxy = Setup::new("", true).await.start().await;
    let draft: &Path = &proxy.home.path().join("draft.toml");
    std::fs::write(draft, ITEM).unwrap();
    let proposed = credshim(proxy.home.path())
        .args(["propose", draft.to_str().unwrap()])
        .env("CREDSHIM_VIEW_SOCKET", &proxy.socket)
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    let shown = text(&proposed.stdout);
    assert!(proposed.status.success(), "{}", text(&proposed.stderr));
    assert!(
        shown.contains("op_item \"deploy\": 1Password item op://Example/Deploy key -> the client"),
        "{shown}"
    );
    assert!(
        shown.contains("!! the values themselves reach agents"),
        "{shown}"
    );
}
