mod common;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{COMBOS, Downstream, client_for, http1_body, raw_exchange};
use credshim_core::{BaseUrls, InjectSpec, Injector, RuleSet, RuleSpec, Secrets};
use credshim_mitm::{CertificateAuthority, Intercept, Proxy, ProxyConfig, TestingHooks, Upstream};
use credshim_testkit::{
    Alpn, Echo, MockUpstream, TestCa, capture_logs, fake_secret, install_crypto_provider,
};
use secrecy::SecretString;

const STAGING: &str = "staging.example.test";
const SITE_DUMMY: &str = "credshim-site-dummy-0123456789abcdef";

fn spec(name: &str, inject: InjectSpec) -> RuleSpec {
    RuleSpec {
        name: name.to_string(),
        host: STAGING.to_string(),
        extra_hosts: Vec::new(),
        port: None,
        path_prefix: None,
        secret: name.to_string(),
        dummy: None,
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
    let staging = RuleSpec {
        without_dummy: true,
        allow_methods: Some(vec!["GET".to_string(), "HEAD".to_string()]),
        ..spec(
            "staging",
            InjectSpec {
                basic: true,
                user: Some("alice".to_string()),
                ..InjectSpec::default()
            },
        )
    };
    let site = RuleSpec {
        dummy: Some(SITE_DUMMY.to_string()),
        base_url_prefix: Some("/site".to_string()),
        ..spec(
            "site",
            InjectSpec {
                header: Some("x-api-key".to_string()),
                ..InjectSpec::default()
            },
        )
    };
    vec![staging, site]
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
        let password = fake_secret("staging");
        let mut secrets = Secrets::new();
        secrets.insert("staging", SecretString::from(password.as_str()));
        secrets.insert("site", SecretString::from(fake_secret("site")));
        let specs = specs();
        let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap());
        config.base_urls = BaseUrls::from_specs(&specs).unwrap();
        config.base_url_listen = Some("127.0.0.1:0".parse().unwrap());
        config.intercept = Some(Intercept::new(dev_ca.clone(), [STAGING]));
        config.injector = Arc::new(Injector::new(RuleSet::new(specs).unwrap(), secrets).unwrap());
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

    fn signed_in(&self) -> String {
        format!(
            "Basic {}",
            STANDARD.encode(format!("alice:{}", self.password))
        )
    }
}

#[tokio::test]
async fn a_request_without_credentials_reaches_the_upstream_signed_in() {
    for (downstream, alpn) in COMBOS {
        let logs = capture_logs();
        let fixture = Fixture::with(downstream, alpn).await;

        let response = fixture
            .client()
            .get(format!("https://{STAGING}/dashboard"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{downstream:?} {alpn:?}");
        let echo: Echo = response.json().await.unwrap();

        assert_eq!(
            echo.header("authorization"),
            Some(fixture.signed_in().as_str())
        );
        let contents = logs.contents();
        assert!(
            contents.lines().any(|line| line
                .contains(credshim_mitm::AUDIT_TARGET)
                && line.ends_with(
                    r#"host="staging.example.test" port=443 method=GET path="/dashboard" rules=staging decision="inject" status=200"#
                )),
            "{contents}"
        );
        let encoded = STANDARD.encode(format!("alice:{}", fixture.password));
        logs.assert_absent(&[fixture.password.as_str(), encoded.as_str()]);
    }
}

#[tokio::test]
async fn a_request_with_its_own_credentials_reaches_the_upstream_unchanged() {
    for (downstream, alpn) in COMBOS {
        let fixture = Fixture::with(downstream, alpn).await;

        let response = fixture
            .client()
            .get(format!("https://{STAGING}/dashboard"))
            .basic_auth("bob", Some("his-own-password"))
            .send()
            .await
            .unwrap();
        let echo: Echo = response.json().await.unwrap();

        let own = format!("Basic {}", STANDARD.encode("bob:his-own-password"));
        assert_eq!(echo.header("authorization"), Some(own.as_str()));
    }
}

#[tokio::test]
async fn a_request_another_site_makes_the_browser_send_reaches_the_upstream_without_credentials() {
    for (downstream, alpn) in COMBOS {
        let fixture = Fixture::with(downstream, alpn).await;

        let response = fixture
            .client()
            .get(format!("https://{STAGING}/api/me"))
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "cors")
            .header("sec-fetch-dest", "empty")
            .header("origin", "https://elsewhere.example")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{downstream:?} {alpn:?}");
        let echo: Echo = response.json().await.unwrap();
        assert_eq!(echo.header("authorization"), None);

        let response = fixture
            .client()
            .get(format!("https://{STAGING}/dashboard"))
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document")
            .send()
            .await
            .unwrap();
        let echo: Echo = response.json().await.unwrap();
        assert_eq!(
            echo.header("authorization"),
            Some(fixture.signed_in().as_str())
        );
    }
}

#[tokio::test]
async fn a_method_outside_the_allow_list_is_403_and_nothing_reaches_upstream() {
    for (downstream, alpn) in COMBOS {
        let fixture = Fixture::with(downstream, alpn).await;

        let response = fixture
            .client()
            .post(format!("https://{STAGING}/form"))
            .body("a=1")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 403);
        assert_eq!(fixture.mock.request_count(), 0);
    }
}

#[tokio::test]
async fn a_request_through_the_base_url_listener_is_never_signed_in() {
    let fixture = Fixture::with(Downstream::Http1, Alpn::Both).await;
    let base = fixture.proxy.base_url_addr().unwrap();

    let response = reqwest::Client::new()
        .get(format!("http://{base}/site/dashboard"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let echo: Echo = response.json().await.unwrap();

    assert_eq!(echo.path, "/dashboard");
    assert_eq!(echo.header("authorization"), None);
}

#[tokio::test]
async fn a_plain_http_request_to_the_bound_host_is_never_signed_in() {
    install_crypto_provider();
    let plain = MockUpstream::http().start().await;
    let dir = tempfile::tempdir().unwrap();
    let upstream = Upstream::with_testing_hooks(TestingHooks {
        extra_trust_anchors: Vec::new(),
        resolve_overrides: [(STAGING.to_string(), plain.addr())].into_iter().collect(),
    })
    .unwrap();
    let mut staging = specs().remove(0);
    staging.port = Some(plain.port());
    let mut secrets = Secrets::new();
    secrets.insert("staging", SecretString::from(fake_secret("staging")));
    let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap());
    config.intercept = Some(Intercept::new(
        Arc::new(CertificateAuthority::init(dir.path()).unwrap()),
        [STAGING],
    ));
    config.injector =
        Arc::new(Injector::new(RuleSet::new(vec![staging]).unwrap(), secrets).unwrap());
    let proxy = Proxy::bind(config, upstream).await.unwrap();

    let response = raw_exchange(
        proxy.local_addr(),
        &format!(
            "GET {} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            plain.url(STAGING, "/dashboard")
        ),
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let echo: Echo = serde_json::from_str(&http1_body(&response)).unwrap();
    assert_eq!(echo.path, "/dashboard");
    assert_eq!(echo.header("authorization"), None);
}
