use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use credshim_aws::sso::{
    Flow, LoginError, LoginRequestState, LoginRequests, LogoutOutcome, Ntfy, Transport,
};
use credshim_aws::{
    Aws, AwsRule, AwsSsoRoleSpec, Signer, SsoOptions, SsoProvider, SsoSession, SsoSessionSpec,
};
use credshim_core::{Injector, RuleSet, Secrets};
use credshim_mitm::{
    CertificateAuthority, Intercept, Proxy, ProxyConfig, Stats, Switchboard, TestingHooks,
    Upstream, UpstreamTransport, View, ViewAnswer, ViewRequest, ask_view, serve_view,
};
use credshim_secrets::{AgeFileStore, SecretStore};
use credshim_testkit::aws::client_sign;
use credshim_testkit::{
    AwsKeys, ClientPayload, Keyring, LogCapture, MockAws, MockNtfy, MockSso, MockSsoConfig, TestCa,
    capture_logs, install_crypto_provider,
};
use http::{HeaderMap, HeaderValue, StatusCode};

const REGION: &str = "ap-northeast-1";
const STS: &str = "sts.ap-northeast-1.amazonaws.com";
const DYNAMODB: &str = "dynamodb.ap-northeast-1.amazonaws.com";
const OIDC: &str = "oidc.ap-northeast-1.amazonaws.com";
const PORTAL: &str = "portal.sso.ap-northeast-1.amazonaws.com";
const NTFY: &str = "ntfy.credshim.test";
const START_URL: &str = "https://credshim-test.awsapps.com/start";
const SESSION: &str = "work";
const RULE: &str = "aws-sso-dev";
const CLUSTER: &str = "sso-cluster";
const DUMMY: &str = "CREDSHIMSSODUMMYACCESSKEY01";

struct Fixture {
    proxy: Proxy,
    dev_ca: Arc<CertificateAuthority>,
    aws: MockAws,
    sso: MockSso,
    ntfy: MockNtfy,
    session: SsoSession,
    store: Arc<dyn SecretStore>,
    transport: Arc<UpstreamTransport>,
    provider: Arc<SsoProvider>,
    dir: tempfile::TempDir,
}

impl Fixture {
    async fn new(config: MockSsoConfig, options: SsoOptions) -> Self {
        install_crypto_provider();
        let upstream_ca = TestCa::new();
        let keyring = Keyring::default();
        let aws = MockAws::start_with(upstream_ca.issue(&[STS, DYNAMODB]), keyring.clone()).await;
        let sso = MockSso::start(upstream_ca.issue(&[OIDC, PORTAL]), keyring, config).await;
        let ntfy = MockNtfy::start(upstream_ca.issue(&[NTFY])).await;
        let dir = tempfile::tempdir().unwrap();
        let dev_ca = Arc::new(CertificateAuthority::init(&dir.path().join("ca")).unwrap());
        let mut overrides: HashMap<String, std::net::SocketAddr> = [STS, DYNAMODB]
            .iter()
            .map(|host| (host.to_string(), aws.addr()))
            .collect();
        overrides.insert(OIDC.to_string(), sso.addr());
        overrides.insert(PORTAL.to_string(), sso.addr());
        overrides.insert(NTFY.to_string(), ntfy.addr());
        let upstream = Upstream::with_testing_hooks(TestingHooks {
            extra_trust_anchors: vec![upstream_ca.cert_der()],
            resolve_overrides: overrides,
        })
        .unwrap();
        let sessions = SsoSession::from_specs(&[SsoSessionSpec {
            name: SESSION.into(),
            start_url: START_URL.into(),
            region: REGION.into(),
        }])
        .unwrap();
        let rules = AwsRule::from_config(
            &[],
            &[AwsSsoRoleSpec {
                name: RULE.into(),
                dummy_access_key_id: Some(DUMMY.into()),
                session: SESSION.into(),
                account_id: "123456789012".into(),
                role_name: "Developer".into(),
                services: None,
                regions: None,
                operations: None,
                eks_clusters: Some(vec![CLUSTER.into()]),
                limits: Default::default(),
                off_by_default: false,
                takes_over: None,
            }],
            &sessions,
        )
        .unwrap();
        let roles: Vec<_> = rules
            .iter()
            .map(|rule| match rule.source() {
                credshim_aws::Source::Sso(role) => (
                    rule.name().to_string(),
                    role.clone(),
                    rule.dummy().to_string(),
                ),
                _ => unreachable!(),
            })
            .collect();
        let store: Arc<dyn SecretStore> =
            Arc::new(AgeFileStore::new(dir.path().join("secrets.age"), None));
        let transport = Arc::new(UpstreamTransport::new(upstream.clone()));
        let provider = Arc::new(SsoProvider::new(
            sessions.clone(),
            roles,
            store.clone(),
            transport.clone(),
            options,
        ));
        let injector = Injector::new(RuleSet::default(), Secrets::new())
            .unwrap()
            .with_scrub_source(provider.clone());
        let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap());
        config.intercept = Some(
            Intercept::new(dev_ca.clone(), std::iter::empty::<&str>())
                .with_domains([credshim_aws::AWS_DOMAIN]),
        );
        config.doctor_ca = Some(dev_ca.clone());
        config.injector = Arc::new(injector);
        config.aws = Some(Arc::new(
            Aws::new(rules, Signer::default()).with_sso(provider.clone()),
        ));
        let proxy = Proxy::bind(config, upstream).await.unwrap();
        Self {
            proxy,
            dev_ca,
            aws,
            sso,
            ntfy,
            session: sessions.into_iter().next().unwrap(),
            store,
            transport,
            provider,
            dir,
        }
    }

    async fn login(&self) {
        let sso = &self.sso;
        let mut browser = None;
        credshim_aws::sso::login(
            &self.session,
            self.transport.as_ref(),
            self.store.as_ref(),
            Flow::browser(),
            |prompt| browser = Some(sso.approve_in_browser(&prompt.url)),
        )
        .await
        .unwrap();
        assert_eq!(browser.unwrap().await.unwrap(), 200);
    }

    async fn login_with(
        &self,
        flow: Flow,
        browser: impl AsyncFnOnce(String),
    ) -> Result<(), LoginError> {
        let (url_tx, url_rx) = tokio::sync::oneshot::channel();
        let login = credshim_aws::sso::login(
            &self.session,
            self.transport.as_ref(),
            self.store.as_ref(),
            flow,
            |prompt| url_tx.send(prompt.clone()).unwrap(),
        );
        let act = async {
            if let Ok(prompt) = url_rx.await {
                browser(prompt.url).await;
            }
        };
        let (result, ()) = tokio::join!(login, act);
        result
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://{}", self.proxy.local_addr())).unwrap())
            .tls_certs_only([
                reqwest::Certificate::from_der(self.dev_ca.cert_der().as_ref()).unwrap(),
            ])
            .http1_only()
            .build()
            .unwrap()
    }

    async fn caller_identity(&self) -> (StatusCode, String) {
        let body = b"Action=GetCallerIdentity&Version=2011-06-15".to_vec();
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
        );
        self.send(STS, "sts", headers, body).await
    }

    async fn list_tables(&self) -> (StatusCode, String) {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/x-amz-json-1.0"),
        );
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("DynamoDB_20120810.ListTables"),
        );
        self.send(DYNAMODB, "dynamodb", headers, b"{}".to_vec())
            .await
    }

    async fn send(
        &self,
        host: &str,
        service: &str,
        mut headers: HeaderMap,
        body: Vec<u8>,
    ) -> (StatusCode, String) {
        let url = format!("https://{host}/");
        client_sign(
            "POST",
            &url,
            &mut headers,
            ClientPayload::Bytes(&body),
            &AwsKeys {
                access_key_id: DUMMY.into(),
                secret_access_key: "credshim-dummy-secret".into(),
            },
            REGION,
            service,
        );
        let response = self
            .client()
            .post(&url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        (status, response.text().await.unwrap())
    }

    fn stored(&self) -> Option<String> {
        use secrecy::ExposeSecret;
        self.store
            .get(&self.session.secret_name())
            .unwrap()
            .map(|secret| secret.expose_secret().to_string())
    }

    fn assert_nothing_leaked(&self, logs: &LogCapture, bodies: &[&str]) {
        let secrets = self.sso.issued_secrets();
        assert!(!secrets.is_empty());
        let needles: Vec<&str> = secrets.iter().map(String::as_str).collect();
        logs.assert_absent(&needles);
        for body in bodies {
            for secret in &needles {
                assert!(
                    !body.contains(secret),
                    "a real SSO credential reached the client"
                );
            }
        }
        assert_absent_on_disk(self.dir.path(), &needles);
    }
}

fn assert_absent_on_disk(dir: &Path, needles: &[&str]) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_absent_on_disk(&path, needles);
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        for needle in needles {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "{} holds a real SSO credential in plaintext",
                path.display()
            );
        }
    }
}

fn quick(refresh_before: Duration) -> SsoOptions {
    SsoOptions {
        refresh_before,
        store_recheck: Duration::ZERO,
    }
}

#[tokio::test]
async fn requests_need_a_login_then_use_role_credentials_that_never_reach_the_client() {
    let logs = capture_logs();
    let f = Fixture::new(
        MockSsoConfig::default(),
        quick(SsoOptions::default().refresh_before),
    )
    .await;

    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("<Code>CredShimSsoLoginRequired</Code>"),
        "{body}"
    );
    assert!(body.contains("credshim aws sso login work"), "{body}");
    let (status, json) = f.list_tables().await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        json.contains("\"__type\":\"CredShimSsoLoginRequired\""),
        "{json}"
    );
    assert!(f.aws.requests().is_empty());
    assert!(
        logs.contents().contains("reason=\"sso_login_required\""),
        "{}",
        logs.contents()
    );

    f.login().await;
    assert_eq!(f.sso.start_urls(), [START_URL]);

    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(DUMMY), "{body}");
    let (status, tables) = f.list_tables().await;
    assert_eq!(status, StatusCode::OK, "{tables}");
    let requests = f.aws.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.verdict, Ok(()), "{}", request.host);
        assert!(request.headers.contains_key("x-amz-security-token"));
    }
    assert_eq!(f.sso.counts().role_credentials, 1);
    f.assert_nothing_leaked(&logs, &[&body, &tables]);
}

#[tokio::test]
async fn role_credentials_are_replaced_before_they_expire_and_no_request_fails() {
    let logs = capture_logs();
    let f = Fixture::new(
        MockSsoConfig {
            role_lifetime: Duration::from_secs(3),
            ..MockSsoConfig::default()
        },
        quick(Duration::from_secs(2)),
    )
    .await;
    f.login().await;

    let mut bodies = Vec::new();
    for _ in 0..12 {
        let (status, body) = f.caller_identity().await;
        assert_eq!(status, StatusCode::OK, "{body}");
        bodies.push(body);
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    assert!(f.sso.counts().role_credentials >= 3, "{:?}", f.sso.counts());
    assert!(
        f.aws
            .requests()
            .iter()
            .all(|request| request.verdict.is_ok())
    );
    let bodies: Vec<&str> = bodies.iter().map(String::as_str).collect();
    f.assert_nothing_leaked(&logs, &bodies);
}

#[tokio::test]
async fn an_expiring_sso_token_is_refreshed_and_saved_back_encrypted() {
    let logs = capture_logs();
    let f = Fixture::new(
        MockSsoConfig {
            access_token_lifetime: Duration::from_secs(3),
            ..MockSsoConfig::default()
        },
        quick(Duration::from_secs(2)),
    )
    .await;
    f.login().await;
    let first = f.stored().unwrap();

    for _ in 0..8 {
        let (status, body) = f.caller_identity().await;
        assert_eq!(status, StatusCode::OK, "{body}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let counts = f.sso.counts();
    assert!(counts.refreshes >= 1, "{counts:?}");
    assert_eq!(counts.code_tokens, 1);
    assert_ne!(f.stored().unwrap(), first);
    f.assert_nothing_leaked(&logs, &[]);
}

#[tokio::test]
async fn after_the_sso_token_expires_nothing_reaches_aws_until_the_next_login() {
    let logs = capture_logs();
    let f = Fixture::new(
        MockSsoConfig {
            access_token_lifetime: Duration::from_secs(2),
            issue_refresh_tokens: false,
            ..MockSsoConfig::default()
        },
        quick(Duration::from_secs(1)),
    )
    .await;
    f.login().await;
    let (status, _) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK);
    let reached = f.aws.requests().len();

    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("credshim aws sso login work"), "{body}");
    assert_eq!(f.aws.requests().len(), reached);

    f.login().await;
    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(f.aws.requests().len(), reached + 1);
    f.assert_nothing_leaked(&logs, &[&body]);
}

#[tokio::test]
async fn logout_revokes_the_token_and_the_next_role_fetch_needs_a_login() {
    let logs = capture_logs();
    let f = Fixture::new(
        MockSsoConfig {
            role_lifetime: Duration::from_secs(2),
            ..MockSsoConfig::default()
        },
        quick(Duration::from_secs(1)),
    )
    .await;
    f.login().await;
    let (status, _) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK);

    let outcome = credshim_aws::sso::logout(&f.session, f.transport.as_ref(), f.store.as_ref())
        .await
        .unwrap();
    assert_eq!(outcome, LogoutOutcome::Revoked);
    assert_eq!(f.stored(), None);
    assert_eq!(f.sso.counts().logouts, 1);
    let outcome = credshim_aws::sso::logout(&f.session, f.transport.as_ref(), f.store.as_ref())
        .await
        .unwrap();
    assert_eq!(outcome, LogoutOutcome::NotLoggedIn);

    tokio::time::sleep(Duration::from_millis(1200)).await;
    let reached = f.aws.requests().len();
    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(f.aws.requests().len(), reached);
    f.assert_nothing_leaked(&logs, &[&body]);
}

#[tokio::test]
async fn clients_still_cannot_reach_the_sso_endpoints_the_proxy_itself_uses() {
    let f = Fixture::new(MockSsoConfig::default(), SsoOptions::default()).await;
    f.login().await;
    let before = f.sso.counts();

    for host in [OIDC, PORTAL] {
        let err = f
            .client()
            .post(format!("https://{host}/token"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_connect(), "{host}: {err}");
    }
    assert_eq!(f.sso.counts(), before);

    let direct = f
        .transport
        .send(
            http::Request::get(format!("https://{PORTAL}/federation/credentials"))
                .header("host", PORTAL)
                .body(Bytes::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(direct.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(f.sso.counts().role_requests, before.role_requests + 1);
}

#[tokio::test]
async fn a_login_removed_from_the_store_is_never_written_back_by_a_refresh() {
    let f = Fixture::new(
        MockSsoConfig {
            access_token_lifetime: Duration::from_secs(3),
            ..MockSsoConfig::default()
        },
        quick(Duration::from_secs(2)),
    )
    .await;
    f.login().await;
    let (status, _) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK);

    assert!(f.store.remove(&f.session.secret_name()).unwrap());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let reached = f.aws.requests().len();
    let (status, body) = f.caller_identity().await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(f.aws.requests().len(), reached);
    assert_eq!(f.stored(), None);
}

#[tokio::test]
async fn logout_after_the_access_token_expired_refreshes_it_to_end_the_session() {
    let f = Fixture::new(
        MockSsoConfig {
            access_token_lifetime: Duration::from_secs(1),
            ..MockSsoConfig::default()
        },
        SsoOptions::default(),
    )
    .await;
    f.login().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let outcome = credshim_aws::sso::logout(&f.session, f.transport.as_ref(), f.store.as_ref())
        .await
        .unwrap();

    assert_eq!(outcome, LogoutOutcome::Revoked);
    assert_eq!(f.sso.counts().refreshes, 1);
    assert_eq!(f.sso.counts().logouts, 1);
    assert_eq!(f.stored(), None);
}

#[tokio::test]
async fn failing_identity_center_calls_are_not_repeated_for_every_request() {
    let f = Fixture::new(
        MockSsoConfig {
            access_token_lifetime: Duration::from_secs(2),
            ..MockSsoConfig::default()
        },
        quick(Duration::from_secs(1)),
    )
    .await;
    f.login().await;
    f.sso
        .fail_role_credentials(Some(StatusCode::INTERNAL_SERVER_ERROR));
    for _ in 0..3 {
        let (status, body) = f.caller_identity().await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(body.contains("CredShimSsoUnavailable"), "{body}");
    }
    assert_eq!(f.sso.counts().role_requests, 1);

    f.sso.fail_role_credentials(None);
    f.sso.revoke_refresh_tokens();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let attempts = f.sso.counts().refresh_attempts;
    for _ in 0..3 {
        let (status, _) = f.caller_identity().await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(f.sso.counts().refresh_attempts, attempts + 1);
    assert!(f.aws.requests().is_empty());
}

fn callback_port(url: &str) -> u16 {
    let (_, query) = url.split_once('?').unwrap();
    let redirect = form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "redirect_uri")
        .unwrap()
        .1
        .into_owned();
    redirect
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix("/oauth/callback"))
        .unwrap()
        .parse()
        .unwrap()
}

async fn raw_request(port: u16, request: &[u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let _ = stream.write_all(request).await;
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response).await;
    response
}

#[tokio::test]
async fn a_browser_login_ignores_local_requests_that_do_not_carry_its_state() {
    let logs = capture_logs();
    let f = Fixture::new(
        MockSsoConfig::default(),
        quick(SsoOptions::default().refresh_before),
    )
    .await;
    let sso = &f.sso;

    let result = f
        .login_with(Flow::browser(), async |url| {
            let port = callback_port(&url);
            let idle = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let forged = raw_request(
                port,
                b"GET /oauth/callback?code=forged&state=guessed HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n",
            )
            .await;
            assert!(forged.starts_with("HTTP/1.1 400"), "{forged}");
            let denied = raw_request(
                port,
                b"GET /oauth/callback?error=access_denied HTTP/1.1\r\n\r\n",
            )
            .await;
            assert!(denied.starts_with("HTTP/1.1 400"), "{denied}");
            let other = raw_request(port, b"GET / HTTP/1.1\r\n\r\n").await;
            assert!(other.starts_with("HTTP/1.1 404"), "{other}");
            let post = raw_request(port, b"POST /oauth/callback HTTP/1.1\r\n\r\n").await;
            assert!(post.starts_with("HTTP/1.1 404"), "{post}");
            let huge = raw_request(port, &vec![b'A'; 64 * 1024]).await;
            assert!(huge.is_empty(), "{huge}");
            assert_eq!(sso.approve_in_browser(&url).await.unwrap(), 200);
            drop(idle);
        })
        .await;

    result.unwrap();
    assert_eq!(f.sso.counts().code_tokens, 1);
    assert_eq!(f.sso.start_urls(), [START_URL]);
    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    f.assert_nothing_leaked(&logs, &[&body]);
}

#[tokio::test]
async fn a_browser_login_stops_listening_once_done() {
    let f = Fixture::new(MockSsoConfig::default(), SsoOptions::default()).await;
    let sso = &f.sso;
    let mut port = 0;

    f.login_with(Flow::browser(), async |url| {
        port = callback_port(&url);
        assert_eq!(sso.approve_in_browser(&url).await.unwrap(), 200);
    })
    .await
    .unwrap();

    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_login_refused_in_the_browser_stores_nothing() {
    let f = Fixture::new(
        MockSsoConfig {
            deny_authorization: true,
            ..MockSsoConfig::default()
        },
        SsoOptions::default(),
    )
    .await;
    let sso = &f.sso;

    let result = f
        .login_with(Flow::browser(), async |url| {
            assert_eq!(sso.approve_in_browser(&url).await.unwrap(), 200);
        })
        .await;

    assert!(
        matches!(&result, Err(LoginError::Denied(reason)) if reason == "access_denied"),
        "{result:?}"
    );
    assert_eq!(f.stored(), None);
    assert_eq!(f.sso.counts().code_tokens, 0);
}

#[tokio::test]
async fn a_browser_login_nobody_approves_times_out_and_stores_nothing() {
    let f = Fixture::new(MockSsoConfig::default(), SsoOptions::default()).await;

    let result = f
        .login_with(
            Flow::Browser {
                timeout: Duration::from_millis(300),
            },
            async |_| {},
        )
        .await;

    assert!(matches!(result, Err(LoginError::TimedOut)), "{result:?}");
    assert_eq!(f.stored(), None);
}

#[tokio::test]
async fn the_device_code_flow_still_logs_in_for_a_browser_elsewhere() {
    let logs = capture_logs();
    let f = Fixture::new(MockSsoConfig::default(), SsoOptions::default()).await;
    let sso = &f.sso;

    credshim_aws::sso::login(
        &f.session,
        f.transport.as_ref(),
        f.store.as_ref(),
        Flow::DeviceCode,
        |prompt| sso.approve(prompt.user_code.as_deref().unwrap()),
    )
    .await
    .unwrap();

    assert_eq!(f.sso.counts().device_tokens, 1);
    assert_eq!(f.sso.counts().code_tokens, 0);
    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    f.assert_nothing_leaked(&logs, &[&body]);
}

struct Requests {
    socket: std::path::PathBuf,
    _dir: tempfile::TempDir,
    _server: tokio::task::JoinHandle<()>,
}

impl Requests {
    async fn ask(&self, start: bool) -> ViewAnswer {
        ask_view(
            &self.socket,
            &ViewRequest::SsoLogin {
                session: SESSION.into(),
                start,
            },
        )
        .await
        .unwrap()
    }

    async fn ask_for(&self, session: &str) -> ViewAnswer {
        ask_view(
            &self.socket,
            &ViewRequest::SsoLogin {
                session: session.into(),
                start: true,
            },
        )
        .await
        .unwrap()
    }

    async fn wait_until(&self, wanted: LoginRequestState) -> ViewAnswer {
        for _ in 0..100 {
            let answer = self.ask(false).await;
            if matches!(&answer, ViewAnswer::SsoLogin { state, .. } if *state == wanted) {
                return answer;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the login request never became {wanted:?}");
    }
}

impl Fixture {
    fn requests(&self, cooldown: Duration) -> Requests {
        let ntfy = Ntfy::new(
            &format!("https://{NTFY}"),
            self.store.clone(),
            self.transport.clone(),
        )
        .unwrap();
        let requests = Arc::new(
            LoginRequests::new(ntfy, self.store.clone(), self.transport.clone())
                .with_cooldown(cooldown),
        );
        requests.set_provider(Some(self.provider.clone()));
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("view.sock");
        let view = View::new(
            Arc::new(Stats::new([RULE])),
            Arc::new(Switchboard::open(None)),
            None,
        )
        .with_sso_logins(requests, tokio::runtime::Handle::current());
        let server = serve_view(&socket, Arc::new(view)).unwrap();
        Requests {
            socket,
            _dir: dir,
            _server: server,
        }
    }
}

fn state_of(answer: &ViewAnswer) -> LoginRequestState {
    match answer {
        ViewAnswer::SsoLogin { state, .. } => *state,
        other => panic!("expected an SSO login answer, got {other:?}"),
    }
}

fn error_of(answer: &ViewAnswer) -> &str {
    match answer {
        ViewAnswer::Error { error } => error,
        other => panic!("expected an error, got {other:?}"),
    }
}

fn shown_code(message: &str) -> String {
    message
        .split("shows the code ")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_asks_for_a_login_and_a_person_allows_it_from_the_notification() {
    let logs = capture_logs();
    let f = Fixture::new(MockSsoConfig::default(), quick(Duration::ZERO)).await;
    let topic = credshim_aws::sso::store_new_topic(f.store.as_ref()).unwrap();
    let requests = f.requests(Duration::from_secs(60));

    let asked = requests.ask(true).await;
    assert_eq!(state_of(&asked), LoginRequestState::Pending);
    let shown = serde_json::to_string(&asked).unwrap();
    assert!(!shown.contains(&topic), "{shown}");
    let published = f.ntfy.published();
    assert_eq!(published.len(), 1);
    let notice = &published[0].body;
    assert_eq!(notice["topic"], topic.as_str());
    assert_eq!(published[0].path, "/");
    let message = notice["message"].as_str().unwrap();
    let code = shown_code(message);
    assert!(message.contains(START_URL), "{message}");
    assert!(
        notice["click"].as_str().unwrap().contains(&code),
        "{notice}"
    );
    assert!(!shown.contains(&code), "{shown}");

    assert_eq!(
        state_of(&requests.ask(true).await),
        LoginRequestState::Pending
    );
    assert_eq!(f.ntfy.published().len(), 1);
    assert_eq!(f.sso.counts().registrations, 1);

    f.sso.approve(&code);
    requests.wait_until(LoginRequestState::LoggedIn).await;
    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(
        state_of(&requests.ask(true).await),
        LoginRequestState::LoggedIn
    );
    assert_eq!(f.ntfy.published().len(), 1);
    assert!(
        logs.contents().contains("decision=\"logged_in\""),
        "{}",
        logs.contents()
    );
    logs.assert_absent(&[&topic]);
    f.assert_nothing_leaked(&logs, &[&body]);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_login_starts_without_a_topic_only_the_proxy_knows() {
    let logs = capture_logs();
    let f = Fixture::new(MockSsoConfig::default(), quick(Duration::ZERO)).await;
    let requests = f.requests(Duration::from_secs(60));

    let missing = requests.ask(true).await;
    assert!(
        error_of(&missing).contains("no ntfy topic is stored"),
        "{missing:?}"
    );
    let guessable = credshim_testkit::fake_secret("short")
        .rsplit('-')
        .next()
        .unwrap()[..16]
        .to_string();
    f.store
        .set(
            credshim_aws::sso::NTFY_TOPIC_SECRET,
            secrecy::SecretString::from(guessable.clone()),
        )
        .unwrap();
    let short = requests.ask(true).await;
    assert!(
        error_of(&short).contains("others could guess it"),
        "{short:?}"
    );
    assert_eq!(f.sso.counts().registrations, 0);
    assert!(f.ntfy.published().is_empty());

    let topic = credshim_aws::sso::store_new_topic(f.store.as_ref()).unwrap();
    f.ntfy.answer_with(StatusCode::FORBIDDEN);
    let refused = requests.ask(true).await;
    assert!(
        error_of(&refused).contains("ntfy server refused the notification (403 Forbidden)"),
        "{refused:?}"
    );
    assert!(!error_of(&refused).contains(&topic));
    assert_eq!(
        state_of(&requests.ask(false).await),
        LoginRequestState::NotRequested
    );
    assert_eq!(f.stored(), None);

    let unknown = requests.ask_for("other").await;
    assert!(
        error_of(&unknown)
            .contains("no [[aws_sso_role]] uses an [[aws_sso_session]] named \"other\""),
        "{unknown:?}"
    );
    logs.assert_absent(&[&topic, &guessable]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unanswered_request_expires_says_so_and_holds_off_the_next_one() {
    let f = Fixture::new(
        MockSsoConfig {
            device_expires_in_secs: 2,
            ..MockSsoConfig::default()
        },
        quick(Duration::ZERO),
    )
    .await;
    credshim_aws::sso::store_new_topic(f.store.as_ref()).unwrap();
    let requests = f.requests(Duration::from_secs(60));

    assert_eq!(
        state_of(&requests.ask(true).await),
        LoginRequestState::Pending
    );
    let failed = requests.wait_until(LoginRequestState::Failed).await;
    let ViewAnswer::SsoLogin { reason, .. } = &failed else {
        unreachable!()
    };
    assert!(
        reason
            .as_deref()
            .unwrap()
            .contains("not approved before it expired"),
        "{failed:?}"
    );

    let again = requests.ask(true).await;
    assert!(error_of(&again).contains("ask again in"), "{again:?}");
    assert_eq!(f.ntfy.published().len(), 1);
    assert_eq!(f.stored(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_aws_revoked_can_be_asked_for_again() {
    let f = Fixture::new(MockSsoConfig::default(), quick(Duration::ZERO)).await;
    credshim_aws::sso::store_new_topic(f.store.as_ref()).unwrap();
    let requests = f.requests(Duration::from_secs(60));
    f.login().await;
    f.sso.revoke_access_tokens();
    f.sso.revoke_refresh_tokens();

    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("CredShimSsoLoginRequired"), "{body}");

    assert_eq!(
        state_of(&requests.ask(true).await),
        LoginRequestState::Pending
    );
    let code = shown_code(f.ntfy.published()[0].body["message"].as_str().unwrap());
    f.sso.approve(&code);
    requests.wait_until(LoginRequestState::LoggedIn).await;
    let (status, body) = f.caller_identity().await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_next_login_request_waits_from_the_end_of_the_last_one() {
    let f = Fixture::new(
        MockSsoConfig {
            device_expires_in_secs: 2,
            ..MockSsoConfig::default()
        },
        quick(Duration::ZERO),
    )
    .await;
    credshim_aws::sso::store_new_topic(f.store.as_ref()).unwrap();
    let requests = f.requests(Duration::from_millis(900));
    assert_eq!(
        state_of(&requests.ask(true).await),
        LoginRequestState::Pending
    );
    requests.wait_until(LoginRequestState::Failed).await;

    let early = requests.ask(true).await;
    assert!(error_of(&early).contains("ask again in"), "{early:?}");
    assert_eq!(f.ntfy.published().len(), 1);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        state_of(&requests.ask(true).await),
        LoginRequestState::Pending
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passing_failure_while_waiting_for_approval_does_not_end_the_login() {
    let f = Fixture::new(MockSsoConfig::default(), quick(Duration::ZERO)).await;
    credshim_aws::sso::store_new_topic(f.store.as_ref()).unwrap();
    let requests = f.requests(Duration::from_secs(60));
    f.sso.fail_tokens(Some(StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(
        state_of(&requests.ask(true).await),
        LoginRequestState::Pending
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;

    f.sso.fail_tokens(None);
    let code = shown_code(f.ntfy.published()[0].body["message"].as_str().unwrap());
    f.sso.approve(&code);

    requests.wait_until(LoginRequestState::LoggedIn).await;
}

#[tokio::test]
async fn an_eks_token_does_not_claim_to_outlive_the_role_credentials_that_signed_it() {
    use secrecy::ExposeSecret;

    let lifetime = Duration::from_secs(300);
    let f = Fixture::new(
        MockSsoConfig {
            role_lifetime: lifetime,
            ..MockSsoConfig::default()
        },
        quick(Duration::from_secs(1)),
    )
    .await;
    f.login().await;
    let ca_pem =
        std::fs::read_to_string(f.dir.path().join("ca").join(credshim_mitm::ca::CERT_FILE))
            .unwrap();

    let token = credshim_mitm::fetch_eks_token(
        f.proxy.local_addr(),
        &ca_pem,
        "test CA",
        DUMMY,
        &credshim_mitm::TokenRequest {
            cluster: CLUSTER.into(),
            region: REGION.into(),
            api_version: Default::default(),
            role_arn: None,
        },
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    let credshim_mitm::EksToken::Issued(credential) = token else {
        panic!("no token");
    };
    let value: serde_json::Value = serde_json::from_str(credential.expose_secret()).unwrap();
    let expires = time::OffsetDateTime::parse(
        value["status"]["expirationTimestamp"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(
        expires <= time::OffsetDateTime::now_utc() + lifetime,
        "{expires}"
    );
}
