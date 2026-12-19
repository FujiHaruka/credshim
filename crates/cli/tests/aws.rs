mod common;

use std::path::Path;

use common::{OPENAI_DUMMY, openai_rule, output, spawn_run, store_secret, write_config};
use credshim_testkit::{MockUpstream, fake_secret};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

async fn ca_init(home: &Path) {
    let ca = home.join("ca").display().to_string();
    assert!(
        output(home, &["ca", "init", "--dir", &ca])
            .await
            .status
            .success()
    );
}

async fn aws_preset(home: &Path) -> String {
    let preset = output(home, &["preset", "aws"]).await;
    assert!(preset.status.success(), "{}", stderr(&preset));
    String::from_utf8(preset.stdout).unwrap()
}

fn dummy_of(preset: &str) -> String {
    preset
        .lines()
        .find_map(|line| line.strip_prefix("dummy_access_key_id = "))
        .unwrap()
        .trim_matches('"')
        .to_string()
}

async fn raw(addr: &str, request: &str) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tcp.read_to_string(&mut response).await.unwrap();
    response
}

async fn connect_head(addr: &str, host: &str) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

#[tokio::test]
async fn the_aws_preset_runs_once_both_secrets_exist_and_keeps_the_dummy_off_plain_http() {
    let home = tempfile::tempdir().unwrap();
    ca_init(home.path()).await;
    let preset = aws_preset(home.path()).await;
    let dummy = dummy_of(&preset);
    assert!(dummy.starts_with("CREDSHIMAWS"), "{dummy}");
    let config = write_config(home.path(), &preset);

    let missing = output(
        home.path(),
        &["run", "--listen", "127.0.0.1:0", "--config", &config],
    )
    .await;
    assert!(!missing.status.success());
    assert!(
        stderr(&missing).contains("credshim secret set aws-access-key-id"),
        "{}",
        stderr(&missing)
    );

    store_secret(home.path(), "aws-access-key-id", "AKIA credshim");
    store_secret(home.path(), "aws-secret-access-key", &fake_secret("aws"));
    let unusable = output(
        home.path(),
        &["run", "--listen", "127.0.0.1:0", "--config", &config],
    )
    .await;
    assert!(!unusable.status.success());
    let message = stderr(&unusable);
    assert!(
        message.contains("aws_key \"aws\" cannot be used"),
        "{message}"
    );
    assert!(!message.contains("AKIA credshim"), "{message}");

    store_secret(
        home.path(),
        "aws-access-key-id",
        &format!("AKIA{}", fake_secret("id")),
    );
    let proxy = spawn_run(
        home.path(),
        &["--listen", "127.0.0.1:0", "--config", &config],
    )
    .await;
    let mock = MockUpstream::http().start().await;
    let target = mock.url("127.0.0.1", "/");
    let response = raw(
        &proxy.addr,
        &format!(
            "GET {target} HTTP/1.1\r\nHost: x\r\nAuthorization: AWS4-HMAC-SHA256 Credential={dummy}/20261001/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=00\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(mock.requests().is_empty());
}

#[tokio::test]
async fn aws_key_dummies_must_not_overlap_rule_dummies() {
    let home = tempfile::tempdir().unwrap();
    let config = write_config(
        home.path(),
        &format!(
            "{}\n[[aws_key]]\nname = \"aws\"\ndummy_access_key_id = \"{OPENAI_DUMMY}\"\naccess_key_id = \"a\"\nsecret_access_key = \"b\"\n",
            openai_rule("api.openai.com", 443)
        ),
    );
    let run = output(
        home.path(),
        &["run", "--listen", "127.0.0.1:0", "--config", &config],
    )
    .await;
    assert!(!run.status.success());
    assert!(
        stderr(&run).contains("aws_key \"aws\" and rule \"openai\""),
        "{}",
        stderr(&run)
    );

    let config = write_config(
        home.path(),
        "[[aws_key]]\nname = \"aws\"\ndummy_access_key_id = \"short\"\naccess_key_id = \"a\"\nsecret_access_key = \"b\"\n",
    );
    let run = output(
        home.path(),
        &["run", "--listen", "127.0.0.1:0", "--config", &config],
    )
    .await;
    assert!(!run.status.success());
    assert!(
        stderr(&run).contains("dummy_access_key_id must be"),
        "{}",
        stderr(&run)
    );
}

#[tokio::test]
async fn sso_and_signin_endpoints_are_refused_even_without_aws_config() {
    let home = tempfile::tempdir().unwrap();
    let proxy = spawn_run(home.path(), &["--listen", "127.0.0.1:0"]).await;
    for host in [
        "oidc.us-east-1.amazonaws.com",
        "portal.sso.us-east-1.amazonaws.com",
        "us-east-1.signin.aws.amazon.com",
        "oauth.signin.aws",
    ] {
        let response = connect_head(&proxy.addr, host).await;
        assert!(response.starts_with("HTTP/1.1 403"), "{host}: {response}");
    }
}

#[tokio::test]
async fn an_sso_preset_runs_before_any_login_and_says_how_to_log_in() {
    let home = tempfile::tempdir().unwrap();
    ca_init(home.path()).await;
    let preset = output(home.path(), &["preset", "aws-sso"]).await;
    assert!(preset.status.success(), "{}", stderr(&preset));
    let preset = String::from_utf8(preset.stdout).unwrap();
    assert!(dummy_of(&preset).starts_with("CREDSHIMAWS"), "{preset}");
    let config = write_config(home.path(), &preset);

    let mut child = common::credshim(home.path())
        .args(["run", "--listen", "127.0.0.1:0", "--config", &config])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = tokio::io::BufReader::new(child.stderr.take().unwrap()).lines();
    let mut seen = String::new();
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            seen.push_str(&line);
            seen.push('\n');
            if line.contains("addr=") {
                break;
            }
        }
    })
    .await
    .expect("the proxy never reported its listen address");
    assert!(seen.contains("addr="), "{seen}");
    assert!(seen.contains("run `credshim aws sso login sso`"), "{seen}");
}

#[tokio::test]
async fn sso_login_is_for_a_person_at_a_terminal_and_logout_needs_no_network_without_a_login() {
    let home = tempfile::tempdir().unwrap();
    let preset = aws_sso_config(home.path()).await;

    for extra in [&[][..], &["--use-device-code"][..]] {
        let mut args = vec!["aws", "sso", "login", "sso", "--config", &preset];
        args.extend_from_slice(extra);
        let login = output(home.path(), &args).await;
        assert!(!login.status.success());
        assert!(
            stderr(&login).contains("stdin is not a TTY"),
            "{}",
            stderr(&login)
        );
    }

    let unknown = output(
        home.path(),
        &["aws", "sso", "logout", "home", "--config", &preset],
    )
    .await;
    assert!(!unknown.status.success());
    assert!(
        stderr(&unknown).contains("no [[aws_sso_session]] is named \"home\""),
        "{}",
        stderr(&unknown)
    );

    let logout = output(
        home.path(),
        &["aws", "sso", "logout", "sso", "--config", &preset],
    )
    .await;
    assert!(logout.status.success(), "{}", stderr(&logout));
    assert!(
        stderr(&logout).contains("was not logged in"),
        "{}",
        stderr(&logout)
    );
}

#[tokio::test]
async fn login_requests_need_ntfy_a_view_socket_and_a_topic_made_at_a_terminal() {
    let home = tempfile::tempdir().unwrap();
    ca_init(home.path()).await;
    let preset =
        String::from_utf8(output(home.path(), &["preset", "aws-sso"]).await.stdout).unwrap();
    let socket = home.path().join("view.sock");
    let view = format!("[view]\nsocket = \"{}\"\n", socket.display());

    let no_view = write_config(home.path(), &format!("{preset}\n[ntfy]\n"));
    let checked = output(home.path(), &["run", "--check", "--config", &no_view]).await;
    assert!(!checked.status.success());
    assert!(
        stderr(&checked).contains("[ntfy] needs [view] socket"),
        "{}",
        stderr(&checked)
    );
    assert!(
        stderr(&checked).contains("docs: credshim docs aws#letting-agents-ask-for-a-login"),
        "{}",
        stderr(&checked)
    );

    let topic = output(home.path(), &["ntfy", "topic", "--config", &no_view]).await;
    assert!(!topic.status.success());
    assert!(
        stderr(&topic).contains("stdin is not a TTY"),
        "{}",
        stderr(&topic)
    );

    let without = write_config(home.path(), &format!("{preset}\n{view}"));
    let proxy = spawn_run(
        home.path(),
        &["--listen", "127.0.0.1:0", "--config", &without],
    )
    .await;
    let socket_arg = socket.display().to_string();
    let refused = output(
        home.path(),
        &["aws", "sso", "request", "sso", "--socket", &socket_arg],
    )
    .await;
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("takes no AWS SSO login requests"),
        "{}",
        stderr(&refused)
    );
    drop(proxy);

    let with = write_config(home.path(), &format!("{preset}\n{view}\n[ntfy]\n"));
    let _proxy = spawn_run(home.path(), &["--listen", "127.0.0.1:0", "--config", &with]).await;
    let asked = output(
        home.path(),
        &["aws", "sso", "request", "sso", "--socket", &socket_arg],
    )
    .await;
    assert!(!asked.status.success());
    assert!(
        stderr(&asked).contains("no ntfy topic is stored"),
        "{}",
        stderr(&asked)
    );
    assert!(
        stderr(&asked).contains("docs: credshim docs aws#letting-agents-ask-for-a-login"),
        "{}",
        stderr(&asked)
    );
}

#[tokio::test]
async fn sso_config_errors_name_the_rule_and_field() {
    let home = tempfile::tempdir().unwrap();
    let cases = [
        (
            "[[aws_sso_session]]\nname = \"sso\"\nstart_url = \"http://x.awsapps.com/start\"\nregion = \"us-east-1\"\n",
            "start_url must be an https:// URL",
        ),
        (
            "[[aws_sso_session]]\nname = \"sso\"\nstart_url = \"https://x.awsapps.com/start\"\nregion = \"us-east-1\"\n\n[[aws_sso_role]]\nname = \"r\"\ndummy_access_key_id = \"CREDSHIMAWSDUMMYDUMMYDUMMY01\"\nsession = \"other\"\naccount_id = \"123456789012\"\nrole_name = \"Dev\"\n",
            "no aws_sso_session is named \"other\"",
        ),
    ];
    for (extra, expected) in cases {
        let config = write_config(home.path(), extra);
        let out = output(
            home.path(),
            &["aws", "sso", "logout", "sso", "--config", &config],
        )
        .await;
        assert!(!out.status.success());
        assert!(stderr(&out).contains(expected), "{}", stderr(&out));
    }
}

async fn aws_sso_config(home: &Path) -> String {
    let preset = output(home, &["preset", "aws-sso"]).await;
    write_config(home, &String::from_utf8(preset.stdout).unwrap())
}

async fn eks_get_token(
    home: &Path,
    proxy: &str,
    dummy: &str,
    cluster: &str,
) -> std::process::Output {
    common::credshim(home)
        .args([
            "aws",
            "eks",
            "get-token",
            "--cluster-name",
            cluster,
            "--output",
            "json",
        ])
        .env("HTTPS_PROXY", format!("http://{proxy}"))
        .env(
            "AWS_CA_BUNDLE",
            home.join("ca").join(credshim_mitm::ca::CERT_FILE),
        )
        .env("AWS_ACCESS_KEY_ID", dummy)
        .env("AWS_REGION", "ap-northeast-1")
        .env(
            "KUBERNETES_EXEC_INFO",
            r#"{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1","spec":{"interactive":false}}"#,
        )
        .env_remove("AWS_PROFILE")
        .env_remove("NODE_EXTRA_CA_CERTS")
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap()
}

#[tokio::test]
async fn aws_eks_get_token_prints_an_exec_credential_only_for_a_listed_cluster() {
    let home = tempfile::tempdir().unwrap();
    ca_init(home.path()).await;
    let preset = aws_preset(home.path()).await;
    let dummy = dummy_of(&preset);
    let config = write_config(
        home.path(),
        &format!("{preset}eks_clusters = [\"ctx-eks-cluster\"]\n"),
    );
    let real_akid = format!("AKIA{}", fake_secret("id"));
    let real_secret = fake_secret("aws");
    store_secret(home.path(), "aws-access-key-id", &real_akid);
    store_secret(home.path(), "aws-secret-access-key", &real_secret);
    let proxy = spawn_run(
        home.path(),
        &["--listen", "127.0.0.1:0", "--config", &config],
    )
    .await;
    let issued = eks_get_token(home.path(), &proxy.addr, &dummy, "ctx-eks-cluster").await;
    assert!(issued.status.success(), "{}", stderr(&issued));
    let credential: serde_json::Value = serde_json::from_slice(&issued.stdout).unwrap();
    assert_eq!(credential["kind"], "ExecCredential");
    assert_eq!(credential["apiVersion"], "client.authentication.k8s.io/v1");
    let token = credential["status"]["token"].as_str().unwrap();
    assert!(token.starts_with("k8s-aws-v1."), "{token}");

    let refused = eks_get_token(home.path(), &proxy.addr, &dummy, "other-cluster").await;
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    let message = stderr(&refused);
    assert!(message.contains("eks_clusters"), "{message}");
    assert!(
        message.contains("docs: credshim docs aws#amazon-eks"),
        "{message}"
    );

    let logged = proxy.wait_for_stderr("eks_token").await;
    assert!(logged.contains("ctx-eks-cluster"), "{logged}");
    for secret in [token, real_akid.as_str(), real_secret.as_str()] {
        assert!(!logged.contains(secret), "a secret reached the proxy log");
    }
}
