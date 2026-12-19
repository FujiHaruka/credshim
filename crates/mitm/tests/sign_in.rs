mod common;

use std::sync::Arc;

use common::{COMBOS, Downstream, client_for};
use credshim_core::{InjectSpec, Injector, RuleSet, RuleSpec, Secrets};
use credshim_mitm::{CertificateAuthority, Intercept, Proxy, ProxyConfig, TestingHooks, Upstream};
use credshim_testkit::{
    Alpn, Echo, MockUpstream, TestCa, capture_logs, fake_secret, install_crypto_provider,
};
use secrecy::SecretString;

const STAGING: &str = "staging.example.test";
const FORM_DUMMY: &str = "credshim-staging-form-0123456789abcdef";
const JSON_DUMMY: &str = "credshim-staging-json-0123456789abcdef";
const FORM: &str = "application/x-www-form-urlencoded";

fn spec(name: &str, dummy: &str, inject: InjectSpec) -> RuleSpec {
    RuleSpec {
        name: name.to_string(),
        host: STAGING.to_string(),
        extra_hosts: Vec::new(),
        port: None,
        path_prefix: None,
        secret: "login".to_string(),
        dummy: Some(dummy.to_string()),
        inject,
        allow_methods: None,
        allow_paths: None,
        limits: Default::default(),
        base_url_prefix: None,
        env: None,
        off_by_default: false,
        without_dummy: false,
    }
}

fn specs() -> Vec<RuleSpec> {
    vec![
        spec(
            "form-login",
            FORM_DUMMY,
            InjectSpec {
                form: Some("user[password]".to_string()),
                path: Some("/users/sign_in".to_string()),
                ..InjectSpec::default()
            },
        ),
        spec(
            "json-login",
            JSON_DUMMY,
            InjectSpec {
                json: Some("/password".to_string()),
                path: Some("/api/sign_in".to_string()),
                ..InjectSpec::default()
            },
        ),
    ]
}

struct Fixture {
    proxy: Proxy,
    dev_ca: Arc<CertificateAuthority>,
    mock: MockUpstream,
    password: String,
    downstream: Downstream,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn with(downstream: Downstream, alpn: Alpn) -> Self {
        install_crypto_provider();
        let upstream_ca = TestCa::new();
        let mock = MockUpstream::https(upstream_ca.issue(&[STAGING]))
            .alpn(alpn)
            .start()
            .await;
        let dir = tempfile::tempdir().unwrap();
        let dev_ca = Arc::new(CertificateAuthority::init(dir.path()).unwrap());
        let upstream = Upstream::with_testing_hooks(TestingHooks {
            extra_trust_anchors: vec![upstream_ca.cert_der()],
            resolve_overrides: [(STAGING.to_string(), mock.addr())].into_iter().collect(),
        })
        .unwrap();
        let password = format!("{} &=+\"q\"", fake_secret("login"));
        let mut secrets = Secrets::new();
        secrets.insert("login", SecretString::from(password.as_str()));
        let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap());
        config.intercept = Some(Intercept::new(dev_ca.clone(), [STAGING]));
        config.injector = Arc::new(Injector::new(RuleSet::new(specs()).unwrap(), secrets).unwrap());
        let proxy = Proxy::bind(config, upstream).await.unwrap();
        Self {
            proxy,
            dev_ca,
            mock,
            password,
            downstream,
            _dir: dir,
        }
    }

    fn client(&self) -> reqwest::Client {
        client_for(
            self.proxy.local_addr(),
            self.dev_ca.cert_der().as_ref(),
            self.downstream,
        )
    }

    async fn post(
        &self,
        path: &str,
        media: &str,
        body: impl Into<reqwest::Body>,
    ) -> reqwest::Response {
        self.client()
            .post(format!("https://{STAGING}{path}"))
            .header("content-type", media)
            .body(body)
            .send()
            .await
            .unwrap()
    }

    fn encoded_password(&self) -> String {
        form_urlencoded::byte_serialize(self.password.as_bytes()).collect()
    }
}

fn sign_in_form(password: &str) -> String {
    format!(
        "authenticity_token=abc&user%5Bemail%5D=a%40example.test&user%5Bpassword%5D={password}&commit=Log+in"
    )
}

#[tokio::test]
async fn the_dummy_in_the_sign_in_field_reaches_the_upstream_as_the_password() {
    for (downstream, alpn) in COMBOS {
        let logs = capture_logs();
        let fixture = Fixture::with(downstream, alpn).await;

        let response = fixture
            .post("/users/sign_in", FORM, sign_in_form(FORM_DUMMY))
            .await;
        assert_eq!(response.status(), 200, "{downstream:?} {alpn:?}");
        let echo: Echo = response.json().await.unwrap();

        assert_eq!(echo.body, sign_in_form(&fixture.encoded_password()));
        assert_eq!(echo.body_len, echo.body.len());
        let contents = logs.contents();
        assert!(
            contents.lines().any(|line| line
                .contains(credshim_mitm::AUDIT_TARGET)
                && line.ends_with(
                    r#"host="staging.example.test" port=443 method=POST path="/users/sign_in" rules=form-login decision="inject" status=200"#
                )),
            "{contents}"
        );
        logs.assert_absent(&[
            fixture.password.as_str(),
            fixture.encoded_password().as_str(),
        ]);
    }
}

#[tokio::test]
async fn the_dummy_in_the_json_field_reaches_the_upstream_as_the_password() {
    for (downstream, alpn) in COMBOS {
        let fixture = Fixture::with(downstream, alpn).await;

        let response = fixture
            .post(
                "/api/sign_in",
                "application/json; charset=utf-8",
                format!(r#"{{"email":"a@example.test","password":"{JSON_DUMMY}"}}"#),
            )
            .await;
        assert_eq!(response.status(), 200, "{downstream:?} {alpn:?}");
        let echo: Echo = response.json().await.unwrap();

        let sent: serde_json::Value = serde_json::from_str(&echo.body).unwrap();
        assert_eq!(sent["password"], fixture.password.as_str());
        assert_eq!(sent["email"], "a@example.test");
    }
}

#[tokio::test]
async fn a_streamed_sign_in_body_is_replaced_too() {
    let fixture = Fixture::with(Downstream::Http1, Alpn::H1Only).await;
    let body = sign_in_form(FORM_DUMMY);
    let (head, tail) = body.split_at(20);
    let chunks: Vec<Result<String, std::io::Error>> =
        vec![Ok(head.to_string()), Ok(tail.to_string())];

    let response = fixture
        .post(
            "/users/sign_in",
            FORM,
            reqwest::Body::wrap_stream(futures_util::stream::iter(chunks)),
        )
        .await;
    assert_eq!(response.status(), 200);
    let echo: Echo = response.json().await.unwrap();

    assert_eq!(echo.body, sign_in_form(&fixture.encoded_password()));
}

#[tokio::test]
async fn a_dummy_outside_the_sign_in_field_is_403_and_nothing_reaches_upstream() {
    for (downstream, alpn) in COMBOS {
        let logs = capture_logs();
        let fixture = Fixture::with(downstream, alpn).await;

        let response = fixture
            .post(
                "/users/sign_in",
                FORM,
                format!("user%5Bemail%5D={FORM_DUMMY}&user%5Bpassword%5D={FORM_DUMMY}"),
            )
            .await;

        assert_eq!(response.status(), 403, "{downstream:?} {alpn:?}");
        assert!(response.headers().contains_key("credshim-error"));
        let text = response.text().await.unwrap();
        assert!(text.contains("form-login"), "{text}");
        assert_eq!(fixture.mock.request_count(), 0);
        logs.assert_absent(&[fixture.password.as_str()]);
    }
}

#[tokio::test]
async fn a_sign_in_body_over_the_limit_is_413_and_nothing_reaches_upstream() {
    let fixture = Fixture::with(Downstream::Http1, Alpn::Both).await;
    let padding = "a".repeat(credshim_core::MAX_SIGN_IN_BODY);

    let response = fixture
        .post(
            "/users/sign_in",
            FORM,
            format!("pad={padding}&user%5Bpassword%5D={FORM_DUMMY}"),
        )
        .await;

    assert_eq!(response.status(), 413);
    assert_eq!(fixture.mock.request_count(), 0);
}

#[tokio::test]
async fn other_requests_to_the_host_are_not_read_or_changed() {
    for (downstream, alpn) in COMBOS {
        let fixture = Fixture::with(downstream, alpn).await;
        let large = "b".repeat(credshim_core::MAX_SIGN_IN_BODY * 2);

        for (path, body) in [
            ("/profile", format!("user%5Bpassword%5D={FORM_DUMMY}")),
            ("/uploads", large.clone()),
        ] {
            let response = fixture.post(path, FORM, body.clone()).await;
            assert_eq!(response.status(), 200, "{path} {downstream:?} {alpn:?}");
            let echo: Echo = response.json().await.unwrap();
            assert_eq!(echo.body_len, body.len());
            if path == "/profile" {
                assert_eq!(echo.body, body);
            }
        }
    }
}
