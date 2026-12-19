use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use credshim_core::switch::State;
use credshim_core::{InjectSpec, Injector, RuleSet, RuleSpec, Secrets};
use credshim_mitm::{
    CertificateAuthority, ControlAnswer, ControlRequest, Details, Guide, Intercept, Proxy,
    ProxyConfig, Stats, Switchboard, TestingHooks, Upstream, fetch_switches, lower_switch,
    serve_status,
};
use credshim_testkit::{
    Echo, MockUpstream, TestCa, capture_logs, fake_secret, install_crypto_provider,
};
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIVE: &str = "api.live.test";
const OPENAI: &str = "api.openai.test";
const LIVE_DUMMY: &str = "credshim-live-AAAAAAAAAAAAAAAAAAAAAAAAAA";
const OPENAI_DUMMY: &str = "credshim-openai-BBBBBBBBBBBBBBBBBBBBBBBB";
const TIMEOUT: Duration = Duration::from_secs(10);

fn rule(name: &str, host: &str, dummy: &str, off_by_default: bool) -> RuleSpec {
    RuleSpec {
        name: name.to_string(),
        host: host.to_string(),
        extra_hosts: Vec::new(),
        port: None,
        path_prefix: None,
        secret: name.to_string(),
        dummy: Some(dummy.to_string()),
        inject: InjectSpec {
            header: Some("authorization".to_string()),
            ..InjectSpec::default()
        },
        allow_methods: None,
        allow_paths: None,
        limits: Default::default(),
        base_url_prefix: None,
        env: None,
        off_by_default,
        without_dummy: false,
    }
}

struct Fixture {
    proxy: Proxy,
    dev_ca: Arc<CertificateAuthority>,
    ca_pem: String,
    mock: MockUpstream,
    board: Arc<Switchboard>,
    secrets: BTreeMap<&'static str, String>,
    dir: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        install_crypto_provider();
        let upstream_ca = TestCa::new();
        let mock = MockUpstream::https(upstream_ca.issue(&[LIVE, OPENAI]))
            .start()
            .await;
        let dir = tempfile::tempdir().unwrap();
        let dev_ca = Arc::new(CertificateAuthority::init(&dir.path().join("ca")).unwrap());
        let ca_pem =
            std::fs::read_to_string(dir.path().join("ca").join(credshim_mitm::ca::CERT_FILE))
                .unwrap();
        let upstream = Upstream::with_testing_hooks(TestingHooks {
            extra_trust_anchors: vec![upstream_ca.cert_der()],
            resolve_overrides: [LIVE, OPENAI]
                .iter()
                .map(|host| (host.to_string(), mock.addr()))
                .collect(),
        })
        .unwrap();
        let rules = RuleSet::new(vec![
            rule("live", LIVE, LIVE_DUMMY, true),
            rule("openai", OPENAI, OPENAI_DUMMY, false),
        ])
        .unwrap();
        let secret_values = BTreeMap::from([
            ("live", fake_secret("switch-live")),
            ("openai", fake_secret("switch-openai")),
        ]);
        let mut secrets = Secrets::new();
        for (name, value) in &secret_values {
            secrets.insert(*name, SecretString::from(value.as_str()));
        }
        let board = Arc::new(Switchboard::open(Some(dir.path().join("switches.json"))));
        board.declare(BTreeMap::from([
            ("live".to_string(), State::Off),
            ("openai".to_string(), State::On),
        ]));
        let injector = Arc::new(
            Injector::new(rules, secrets)
                .unwrap()
                .with_switches(board.switches()),
        );
        let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap());
        config.intercept = Some(Intercept::new(dev_ca.clone(), injector.rules().hosts()));
        config.injector = injector;
        config.doctor_ca = Some(dev_ca.clone());
        config.switchboard = board.clone();
        config.guide = Guide::new(Details::NoAuditLog)
            .with_enable("credshim-svc enable {switch} --for 30m".to_string());
        let proxy = Proxy::bind(config, upstream).await.unwrap();
        Self {
            proxy,
            dev_ca,
            ca_pem,
            mock,
            board,
            secrets: secret_values,
            dir,
        }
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

    async fn call(&self, host: &str, dummy: &str) -> reqwest::Response {
        self.client()
            .get(format!("https://{host}/v1/models"))
            .bearer_auth(dummy)
            .send()
            .await
            .unwrap()
    }

    async fn lower(&self, name: &str, for_secs: Option<u64>) -> ControlAnswer {
        lower_switch(
            self.proxy.local_addr(),
            &self.ca_pem,
            "test CA",
            name,
            for_secs,
            Some("agent says so"),
            TIMEOUT,
        )
        .await
        .unwrap()
        .expect("the proxy answers switch requests")
    }
}

fn switch_of(answer: ControlAnswer) -> credshim_core::switch::Status {
    match answer {
        ControlAnswer::Switch { switch } => switch,
        other => panic!("expected a switch, got {other:?}"),
    }
}

#[tokio::test]
async fn a_rule_off_by_default_is_refused_with_the_command_that_turns_it_on() {
    let logs = capture_logs();
    let fixture = Fixture::new().await;

    let refused = fixture.call(LIVE, LIVE_DUMMY).await;
    assert_eq!(refused.status(), 403);
    assert_eq!(refused.headers()["credshim-error"], "off");
    let body = refused.text().await.unwrap();
    assert!(
        body.contains("rule \"live\" is switched off")
            && body.contains("credshim-svc enable live --for 30m")
            && body.contains("docs: credshim docs troubleshooting#off"),
        "{body}"
    );
    assert_eq!(fixture.mock.request_count(), 0);

    fixture
        .board
        .set(
            "live",
            State::On,
            Some(Duration::from_secs(60)),
            Some("refund"),
        )
        .unwrap();
    let echo: Echo = fixture.call(LIVE, LIVE_DUMMY).await.json().await.unwrap();
    assert_eq!(
        echo.header("authorization"),
        Some(format!("Bearer {}", fixture.secrets["live"]).as_str())
    );

    let ended = switch_of(fixture.lower("live", None).await);
    assert_eq!(ended.state, State::Off);
    assert_eq!(fixture.call(LIVE, LIVE_DUMMY).await.status(), 403);
    assert_eq!(fixture.mock.request_count(), 1);
    let secrets: Vec<&str> = fixture.secrets.values().map(String::as_str).collect();
    logs.assert_absent(&secrets);
}

#[tokio::test]
async fn anyone_can_turn_a_rule_off_but_not_shorten_or_end_that() {
    let fixture = Fixture::new().await;
    assert!(
        fixture
            .call(OPENAI, OPENAI_DUMMY)
            .await
            .status()
            .is_success()
    );

    let first = switch_of(fixture.lower("openai", Some(3600)).await);
    assert_eq!(first.state, State::Off);
    assert_eq!(first.reason.as_deref(), Some("agent says so"));
    let refused = fixture.call(OPENAI, OPENAI_DUMMY).await;
    assert_eq!(refused.status(), 403);
    assert_eq!(refused.headers()["credshim-error"], "off");

    let again = switch_of(fixture.lower("openai", Some(60)).await);
    assert_eq!(again.until, first.until);
    assert!(matches!(
        fixture.lower("openai", None).await,
        ControlAnswer::Error { .. }
    ));
    assert!(matches!(
        fixture.lower("nope", Some(60)).await,
        ControlAnswer::Error { .. }
    ));

    let listed = fetch_switches(
        fixture.proxy.local_addr(),
        &fixture.ca_pem,
        "test CA",
        TIMEOUT,
    )
    .await
    .unwrap();
    let Some(ControlAnswer::Switches { switches }) = listed else {
        panic!("expected the list of switches, got {listed:?}");
    };
    let states: Vec<(&str, State, State)> = switches
        .iter()
        .map(|status| (status.name.as_str(), status.state, status.default))
        .collect();
    assert_eq!(
        states,
        [
            ("live", State::Off, State::Off),
            ("openai", State::Off, State::On)
        ]
    );

    let restarted = Switchboard::open(Some(fixture.dir.path().join("switches.json")));
    assert!(
        !restarted
            .switches()
            .is_on("openai", false, std::time::SystemTime::now())
    );
}

#[tokio::test]
async fn a_web_page_cannot_turn_a_rule_off() {
    let fixture = Fixture::new().await;
    let client = fixture.client();
    let url = "https://credshim.test/switches/off?name=openai&for=3600";

    let plain = client.post(url).send().await.unwrap();
    let cross_site = client
        .post(url)
        .header("credshim-client", "1")
        .header("origin", "https://attacker.example")
        .send()
        .await
        .unwrap();
    let fetched = client
        .post(url)
        .header("credshim-client", "1")
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();

    assert_eq!(plain.status(), 403);
    assert_eq!(cross_site.status(), 403);
    assert_eq!(fetched.status(), 403);
    assert!(
        fixture
            .call(OPENAI, OPENAI_DUMMY)
            .await
            .status()
            .is_success()
    );
}

#[tokio::test]
async fn the_status_socket_takes_switch_commands_and_still_shows_the_counters() {
    let fixture = Fixture::new().await;
    let socket = fixture.dir.path().join("status.sock");
    let _server = serve_status(
        &socket,
        Arc::new(Stats::new(["live", "openai"])),
        fixture.board.clone(),
    )
    .unwrap();
    let ask = |request: Option<ControlRequest>| {
        let socket = socket.clone();
        async move {
            let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
            if let Some(request) = request {
                stream
                    .write_all(serde_json::to_string(&request).unwrap().as_bytes())
                    .await
                    .unwrap();
            }
            stream.shutdown().await.unwrap();
            let mut body = String::new();
            stream.read_to_string(&mut body).await.unwrap();
            body
        }
    };

    let enabled = ask(Some(ControlRequest::Set {
        name: "live".into(),
        state: State::On,
        for_secs: Some(60),
        reason: Some("refund".into()),
    }))
    .await;
    let answer: ControlAnswer = serde_json::from_str(&enabled).unwrap();
    assert_eq!(switch_of(answer).state, State::On);
    assert!(fixture.call(LIVE, LIVE_DUMMY).await.status().is_success());

    let counters = ask(None).await;
    assert!(
        counters.starts_with("{\"rules\":{") && counters.contains("\"off\":0"),
        "{counters}"
    );
    let bad = ask(Some(ControlRequest::Set {
        name: "live".into(),
        state: State::On,
        for_secs: Some(10 * 24 * 60 * 60),
        reason: None,
    }))
    .await;
    assert!(
        matches!(
            serde_json::from_str(&bad).unwrap(),
            ControlAnswer::Error { .. }
        ),
        "{bad}"
    );
}
