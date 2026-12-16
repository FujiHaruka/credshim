mod common;

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use common::{
    OPENAI_DUMMY, Running, credshim, openai_rule, output, spawn_run, store_secret, write_config,
};
use credshim_testkit::fake_secret;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Child;

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

async fn http(port: u16, request: &str) -> Reply {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect();
    Reply {
        status,
        headers,
        body: body.to_string(),
    }
}

fn get(port: u16, path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n{extra}\r\n")
}

fn post(port: u16, path: &str, extra: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n{body}",
        body.len()
    )
}

async fn start(home: &Path) -> (Running, String) {
    let ca = home.join("ca").display().to_string();
    assert!(
        output(home, &["ca", "init", "--dir", &ca])
            .await
            .status
            .success()
    );
    store_secret(home, "openai", &fake_secret("dashboard-openai"));
    let config = write_config(
        home,
        &format!(
            "[audit]\npath = \"{}\"\n\n[view]\nsocket = \"{}\"\n\n{}",
            home.join("audit.jsonl").display(),
            home.join("view.sock").display(),
            openai_rule("api.openai.test", 443)
        ),
    );
    let proxy = spawn_run(home, &["--listen", "127.0.0.1:0", "--config", &config]).await;
    (proxy, config)
}

/// Starts `credshim dashboard` and returns it with its port and first link.
async fn dashboard(home: &Path, config: &str) -> (Child, u16, String) {
    let mut child = credshim(home)
        .args(["dashboard", "--no-open", "--config", config])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    let link = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let line = stdout.next_line().await.unwrap().expect("dashboard exited");
            if let Some(link) = line.strip_prefix("credshim dashboard: ") {
                break link.to_string();
            }
        }
    })
    .await
    .expect("the dashboard never printed its link");
    let port = link
        .trim_start_matches("http://127.0.0.1:")
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    (child, port, link)
}

#[tokio::test]
async fn the_dashboard_shows_the_rules_and_the_audit_log_to_whoever_opened_its_link() {
    let home = tempfile::tempdir().unwrap();
    let (_proxy, config) = start(home.path()).await;
    let (_dashboard, port, link) = dashboard(home.path(), &config).await;
    let path_and_token = link.split_once(&format!("127.0.0.1:{port}")).unwrap().1;

    let anonymous = http(port, &get(port, "/", "")).await;
    assert_eq!(anonymous.status, 401);
    assert!(
        anonymous.body.contains("credshim docs dashboard"),
        "{}",
        anonymous.body
    );
    assert_eq!(
        http(port, &get(port, "/api/overview", "")).await.status,
        401
    );

    let rebound = http(
        port,
        &format!("GET {path_and_token} HTTP/1.1\r\nHost: dashboard.attacker.test:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(rebound.status, 421, "a page reached through another name");

    let opened = http(port, &get(port, path_and_token, "")).await;
    assert_eq!(opened.status, 303);
    let cookie = opened
        .header("set-cookie")
        .expect("a session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert!(
        opened.header("set-cookie").unwrap().contains("HttpOnly")
            && opened
                .header("set-cookie")
                .unwrap()
                .contains("SameSite=Strict")
    );
    assert_eq!(
        http(port, &get(port, path_and_token, "")).await.status,
        401,
        "the link works once"
    );

    let session = format!("Cookie: {cookie}\r\n");
    let page = http(port, &get(port, "/", &session)).await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("CredShim dashboard"));
    let csp = page.header("content-security-policy").unwrap();
    assert!(
        csp.contains("script-src 'self'") && !csp.contains("unsafe"),
        "{csp}"
    );

    let overview = http(port, &get(port, "/api/overview", &session)).await;
    assert_eq!(overview.status, 200, "{}", overview.body);
    let value = overview.json();
    assert_eq!(value["policy"][0]["name"], "openai");
    assert!(
        value["policy"][0]["summary"]
            .as_str()
            .unwrap()
            .contains("api.openai.test"),
        "{value}"
    );
    assert!(
        value["commands"]["enable"]
            .as_str()
            .unwrap()
            .contains("enable {switch} --for 30m")
    );
    assert!(!overview.body.contains(OPENAI_DUMMY), "the dummy stays out");
    assert!(
        !overview.body.contains(&fake_secret("dashboard-openai")),
        "the secret stays out"
    );

    let refused = http(
        port,
        &post(
            port,
            "/api/off",
            &format!("{session}Content-Type: application/json\r\n"),
            r#"{"name":"openai","for_secs":600}"#,
        ),
    )
    .await;
    assert_eq!(refused.status, 403, "a change without the page's Origin");
    let cross_site = http(
        port,
        &post(
            port,
            "/api/off",
            &format!(
                "{session}Content-Type: application/json\r\nOrigin: https://attacker.test\r\n"
            ),
            r#"{"name":"openai","for_secs":600}"#,
        ),
    )
    .await;
    assert_eq!(cross_site.status, 403);

    let off = http(
        port,
        &post(
            port,
            "/api/off",
            &format!(
                "{session}Content-Type: application/json\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\n"
            ),
            r#"{"name":"openai","for_secs":600,"reason":"from the dashboard"}"#,
        ),
    )
    .await;
    assert_eq!(off.status, 200, "{}", off.body);
    assert_eq!(off.json()["switch"]["state"], "off");

    let mut entries = Vec::new();
    for _ in 0..50 {
        let audit = http(port, &get(port, "/api/audit?last=50", &session)).await;
        assert_eq!(audit.status, 200, "{}", audit.body);
        entries = audit.json()["entries"].as_array().unwrap().clone();
        if !entries.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let change = entries
        .iter()
        .find(|entry| entry["fields"]["ingress"] == "switch")
        .unwrap_or_else(|| panic!("no switch entry in {entries:?}"));
    assert_eq!(change["fields"]["rules"], "openai");
    assert_eq!(change["fields"]["by"], "anyone");
    assert_eq!(change["fields"]["reason"], "from the dashboard");
}

#[tokio::test]
async fn the_dashboard_names_the_view_socket_it_could_not_use() {
    let home = tempfile::tempdir().unwrap();
    let socket = home.path().join("missing.sock");
    let failed = credshim(home.path())
        .args(["dashboard", "--no-open", "--socket"])
        .arg(&socket)
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("missing.sock") && stderr.contains("credshim docs dashboard"),
        "{stderr}"
    );
}

#[tokio::test]
async fn env_names_the_view_socket() {
    let home = tempfile::tempdir().unwrap();
    let ca = home.path().join("ca").display().to_string();
    assert!(
        output(home.path(), &["ca", "init", "--dir", &ca])
            .await
            .status
            .success()
    );
    let config = write_config(
        home.path(),
        &format!(
            "[view]\nsocket = \"{}\"\n",
            home.path().join("view.sock").display()
        ),
    );
    let env = output(home.path(), &["env", "--config", &config]).await;
    assert!(
        env.status.success(),
        "{}",
        String::from_utf8_lossy(&env.stderr)
    );
    let stdout = String::from_utf8_lossy(&env.stdout);
    assert!(
        stdout.contains(&format!(
            "export CREDSHIM_VIEW_SOCKET='{}'",
            home.path().join("view.sock").display()
        )),
        "{stdout}"
    );
}

async fn session(port: u16, link: &str) -> String {
    let path = link.split_once(&format!("127.0.0.1:{port}")).unwrap().1;
    let opened = http(port, &get(port, path, "")).await;
    assert_eq!(opened.status, 303);
    let cookie = opened
        .header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    format!("Cookie: {cookie}\r\n")
}

#[tokio::test]
async fn a_reload_shows_the_new_rules() {
    let home = tempfile::tempdir().unwrap();
    let (proxy, config) = start(home.path()).await;
    let (_dashboard, port, link) = dashboard(home.path(), &config).await;
    let session = session(port, &link).await;

    store_secret(home.path(), "github", &fake_secret("dashboard-github"));
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(
        "\n[[rule]]\nname = \"github\"\nhost = \"api.github.test\"\nsecret = \"github\"\ndummy = \"ghp_credshimDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD\"\ninject = { header = \"authorization\" }\n",
    );
    std::fs::write(&config, text).unwrap();
    let pid = rustix::process::Pid::from_raw(proxy.child.id().unwrap() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::HUP).unwrap();
    proxy.wait_for_stderr("reloaded config").await;

    let overview = http(port, &get(port, "/api/overview", &session)).await;
    let names: Vec<String> = overview.json()["policy"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, ["openai", "github"]);
    assert!(
        !overview.body.contains("ghp_credshimDDDD"),
        "the dummy stays out"
    );
}

#[tokio::test]
async fn the_proxy_restarts_with_a_view_socket_other_users_may_open() {
    let home = tempfile::tempdir().unwrap();
    let ca = home.path().join("ca").display().to_string();
    assert!(
        output(home.path(), &["ca", "init", "--dir", &ca])
            .await
            .status
            .success()
    );
    let other = rustix::process::geteuid().as_raw() + 1;
    let socket = home.path().join("view.sock");
    let config = write_config(
        home.path(),
        &format!(
            "[view]\nsocket = \"{}\"\nclient_uids = [{other}]\n",
            socket.display()
        ),
    );
    for _ in 0..2 {
        let mut proxy = spawn_run(
            home.path(),
            &["--listen", "127.0.0.1:0", "--config", &config],
        )
        .await;
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&socket).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o666);
        proxy.child.kill().await.unwrap();
    }
}
