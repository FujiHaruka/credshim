use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use credshim_aws::eks::ApiVersion;
use credshim_aws::{
    AssumeProvider, Aws, AwsAssumeRoleSpec, AwsCredentials, AwsKeySpec, AwsRule, Signer,
};
use credshim_core::switch::{State, Switches};
use credshim_core::{Injector, RuleSet, Secrets};
use credshim_mitm::{
    CertificateAuthority, EksToken, Intercept, Proxy, ProxyConfig, TestingHooks, TokenRequest,
    Upstream, UpstreamTransport, fetch_eks_token,
};
use credshim_testkit::aws::{DENIED_ROLE_SUFFIX, client_sign};
use credshim_testkit::{
    AwsKeys, ClientPayload, LogCapture, MockAws, TestCa, capture_logs, fake_secret,
    install_crypto_provider,
};
use http::{HeaderMap, HeaderValue, StatusCode};
use secrecy::{ExposeSecret, SecretString};

const REGION: &str = "ap-northeast-1";
const STS: &str = "sts.ap-northeast-1.amazonaws.com";
const GLOBAL_STS: &str = "sts.us-east-1.amazonaws.com";
const SOURCE_DUMMY: &str = "CREDSHIMDUMMYAWSSOURCEKEY001";
const OWNER_DUMMY: &str = "CREDSHIMDUMMYAWSOWNERROLE001";
const DENIED_DUMMY: &str = "CREDSHIMDUMMYAWSDENIEDROLE01";
const OWNER_ARN: &str = "arn:aws:iam::123456789012:role/stg-EKSOwnerRole";
const CLUSTER: &str = "stg-eks-cluster";
const TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    proxy: Proxy,
    dev_ca: Arc<CertificateAuthority>,
    ca_pem: String,
    mock: MockAws,
    real: AwsKeys,
    switches: Arc<Switches>,
    _dir: tempfile::TempDir,
}

fn denied_arn() -> String {
    format!("arn:aws:iam::123456789012{DENIED_ROLE_SUFFIX}")
}

fn assumed(name: &str, dummy: &str, role_arn: &str) -> AwsAssumeRoleSpec {
    AwsAssumeRoleSpec {
        name: name.into(),
        dummy_access_key_id: dummy.into(),
        source: "admin".into(),
        role_arn: role_arn.into(),
        role_session_name: None,
        duration_seconds: None,
        services: None,
        regions: None,
        operations: None,
        eks_clusters: Some(vec![CLUSTER.into()]),
        limits: Default::default(),
    }
}

impl Fixture {
    async fn new() -> Self {
        install_crypto_provider();
        let upstream_ca = TestCa::new();
        let real = AwsKeys {
            access_key_id: format!("AKIA{}", fake_secret("source-akid")),
            secret_access_key: fake_secret("source-secret"),
        };
        let mock = MockAws::start(upstream_ca.issue(&[STS, GLOBAL_STS]), real.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let dev_ca = Arc::new(CertificateAuthority::init(dir.path()).unwrap());
        let ca_pem =
            std::fs::read_to_string(dir.path().join(credshim_mitm::ca::CERT_FILE)).unwrap();
        let overrides: HashMap<String, std::net::SocketAddr> = [STS, GLOBAL_STS]
            .iter()
            .map(|host| (host.to_string(), mock.addr()))
            .collect();
        let upstream = Upstream::with_testing_hooks(TestingHooks {
            extra_trust_anchors: vec![upstream_ca.cert_der()],
            resolve_overrides: overrides,
        })
        .unwrap();
        let rules = AwsRule::from_sections(
            &[AwsKeySpec {
                name: "admin".into(),
                dummy_access_key_id: Some(SOURCE_DUMMY.into()),
                access_key_id: "admin-akid".into(),
                secret_access_key: "admin-secret".into(),
                services: None,
                regions: None,
                operations: None,
                eks_clusters: None,
                limits: Default::default(),
                off_by_default: false,
                takes_over: None,
            }],
            &[],
            &[
                assumed("owner", OWNER_DUMMY, OWNER_ARN),
                assumed("denied", DENIED_DUMMY, &denied_arn()),
            ],
            &[],
        )
        .unwrap();
        let mut signer = Signer::default();
        signer.insert(
            "admin",
            SOURCE_DUMMY,
            AwsCredentials::new(
                SecretString::from(real.access_key_id.as_str()),
                SecretString::from(real.secret_access_key.as_str()),
                None,
            )
            .unwrap(),
        );
        let scrub = signer.scrub_pairs();
        let roles: Vec<_> = rules
            .iter()
            .filter_map(|rule| {
                rule.assumed_role().map(|role| {
                    (
                        rule.name().to_string(),
                        role.clone(),
                        rule.dummy().to_string(),
                    )
                })
            })
            .collect();
        let assume = Arc::new(AssumeProvider::new(
            roles,
            Arc::new(UpstreamTransport::new(upstream.clone())),
            Duration::from_secs(600),
        ));
        let injector = Injector::new(RuleSet::default(), Secrets::new())
            .unwrap()
            .also_scrub(scrub)
            .with_scrub_source(assume.clone());
        let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap());
        config.intercept = Some(
            Intercept::new(dev_ca.clone(), std::iter::empty::<&str>())
                .with_domains([credshim_aws::AWS_DOMAIN]),
        );
        config.injector = Arc::new(injector);
        config.doctor_ca = Some(dev_ca.clone());
        let switches = Arc::new(Switches::default());
        switches.declare(
            [
                ("admin".to_string(), State::On),
                ("owner".to_string(), State::On),
                ("denied".to_string(), State::On),
            ]
            .into(),
        );
        config.aws = Some(Arc::new(
            Aws::new(rules, signer)
                .with_assume(assume)
                .with_switches(switches.clone()),
        ));
        let proxy = Proxy::bind(config, upstream).await.unwrap();
        Self {
            proxy,
            dev_ca,
            ca_pem,
            mock,
            real,
            switches,
            _dir: dir,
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

    async fn sts(
        &self,
        access_key_id: &str,
        session_token: Option<&str>,
        form: &str,
    ) -> (StatusCode, String) {
        let url = format!("https://{STS}/");
        let body = form.as_bytes().to_vec();
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
        );
        if let Some(token) = session_token {
            headers.insert(
                "x-amz-security-token",
                HeaderValue::from_str(token).unwrap(),
            );
        }
        client_sign(
            "POST",
            &url,
            &mut headers,
            ClientPayload::Bytes(&body),
            &AwsKeys {
                access_key_id: access_key_id.into(),
                secret_access_key: "credshim-dummy".into(),
            },
            REGION,
            "sts",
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

    async fn assume_role(&self, role_arn: &str, extra: &str) -> (StatusCode, String) {
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("Action", "AssumeRole")
            .append_pair("Version", "2011-06-15")
            .append_pair("RoleArn", role_arn)
            .append_pair("RoleSessionName", "aws-go-sdk-1765800000")
            .finish();
        self.sts(SOURCE_DUMMY, None, &format!("{form}{extra}"))
            .await
    }

    async fn eks_token(&self, role_arn: Option<&str>) -> EksToken {
        fetch_eks_token(
            self.proxy.local_addr(),
            &self.ca_pem,
            "test CA",
            SOURCE_DUMMY,
            &TokenRequest {
                cluster: CLUSTER.into(),
                region: REGION.into(),
                api_version: ApiVersion::V1Beta1,
                role_arn: role_arn.map(str::to_string),
            },
            TIMEOUT,
        )
        .await
        .unwrap()
    }

    fn assert_nothing_leaked(&self, logs: &LogCapture, bodies: &[&str]) {
        let mut secrets = vec![
            self.real.access_key_id.clone(),
            self.real.secret_access_key.clone(),
        ];
        for call in self.mock.assume_role_calls() {
            secrets.push(call.issued.keys.access_key_id);
            secrets.push(call.issued.keys.secret_access_key);
            secrets.extend(call.issued.session_token);
        }
        let needles: Vec<&str> = secrets.iter().map(String::as_str).collect();
        logs.assert_absent(&needles);
        for body in bodies {
            for secret in &needles {
                assert!(
                    !body.contains(secret),
                    "a real credential reached the client"
                );
            }
        }
    }
}

fn xml_text<'a>(text: &'a str, tag: &str) -> &'a str {
    let start = text.find(&format!("<{tag}>")).unwrap() + tag.len() + 2;
    let end = start + text[start..].find(&format!("</{tag}>")).unwrap();
    &text[start..end]
}

#[tokio::test]
async fn assume_role_is_answered_with_dummies_and_their_requests_are_signed_with_the_assumed_role()
{
    let logs = capture_logs();
    let f = Fixture::new().await;

    let (status, answer) = f.assume_role(OWNER_ARN, "").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(xml_text(&answer, "AccessKeyId"), OWNER_DUMMY);
    assert_eq!(
        xml_text(&answer, "SessionToken"),
        credshim_aws::assume::DUMMY_SESSION_TOKEN
    );
    assert_eq!(
        xml_text(&answer, "Arn"),
        "arn:aws:sts::123456789012:assumed-role/stg-EKSOwnerRole/credshim-owner"
    );
    assert!(xml_text(&answer, "Expiration").ends_with('Z'), "{answer}");

    let calls = f.mock.assume_role_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].host, GLOBAL_STS);
    assert_eq!(calls[0].caller, f.real.access_key_id);
    assert_eq!(calls[0].role_arn, OWNER_ARN);
    assert_eq!(calls[0].session_name, "credshim-owner");
    assert_eq!(calls[0].duration_seconds, 3600);

    let (status, identity) = f
        .sts(
            OWNER_DUMMY,
            Some(credshim_aws::assume::DUMMY_SESSION_TOKEN),
            "Action=GetCallerIdentity&Version=2011-06-15",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    assert_eq!(xml_text(&identity, "UserId"), OWNER_DUMMY);
    let forwarded = f.mock.requests();
    let last = forwarded.last().unwrap();
    assert_eq!(last.verdict, Ok(()));
    assert_eq!(
        last.headers
            .get("x-amz-security-token")
            .and_then(|value| value.to_str().ok()),
        calls[0].issued.session_token.as_deref()
    );

    let (status, again) = f.assume_role(OWNER_ARN, "").await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(f.mock.assume_role_calls().len(), 1);

    let contents = logs.contents();
    assert!(contents.contains("decision=\"assume_role\""), "{contents}");
    f.assert_nothing_leaked(&logs, &[&answer, &identity, &again]);
}

#[tokio::test]
async fn assume_role_outside_the_configuration_is_refused_as_before() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let (status, body) = f
        .assume_role("arn:aws:iam::123456789012:role/Other", "")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("operations that issue AWS credentials"),
        "{body}"
    );

    let (status, body) = f.assume_role(OWNER_ARN, "&Policy=%7B%7D").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("RoleSessionName and DurationSeconds"),
        "{body}"
    );

    let (status, body) = f
        .sts(
            OWNER_DUMMY,
            None,
            &format!(
                "Action=AssumeRole&Version=2011-06-15&RoleArn={}&RoleSessionName=s",
                form_urlencoded::byte_serialize(OWNER_ARN.as_bytes()).collect::<String>()
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.contains("operations that issue AWS credentials"),
        "{body}"
    );

    assert!(f.mock.assume_role_calls().is_empty());
    assert!(f.mock.requests().is_empty());
    let contents = logs.contents();
    assert!(
        contents.contains("reason=\"credential_operation\""),
        "{contents}"
    );
    assert!(
        contents.contains("reason=\"assume_role_parameters\""),
        "{contents}"
    );
}

#[tokio::test]
async fn a_role_sts_refuses_is_reported_with_its_reason() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let (status, body) = f.assume_role(&denied_arn(), "").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("CredShimAssumeRoleRefused"), "{body}");
    assert!(body.contains("AccessDenied"), "{body}");
    assert!(
        body.contains(&format!("(access key {SOURCE_DUMMY})")),
        "{body}"
    );
    assert!(body.contains("troubleshooting#error"), "{body}");
    let contents = logs.contents();
    assert!(
        contents.contains("reason=\"assume_role_refused\""),
        "{contents}"
    );
    f.assert_nothing_leaked(&logs, &[&body]);
}

#[tokio::test]
async fn an_eks_token_for_a_role_arn_is_signed_with_the_assumed_role() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let EksToken::Issued(credential) = f.eks_token(Some(OWNER_ARN)).await else {
        panic!("no token");
    };
    let value: serde_json::Value = serde_json::from_str(credential.expose_secret()).unwrap();
    let token = value["status"]["token"].as_str().unwrap().to_string();
    let encoded = token.strip_prefix("k8s-aws-v1.").unwrap();
    let url = String::from_utf8(URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
    let calls = f.mock.assume_role_calls();
    assert_eq!(calls.len(), 1);
    let issued = &calls[0].issued;
    assert!(
        url.contains(&format!(
            "X-Amz-Credential={}%2F",
            issued.keys.access_key_id
        )),
        "the token is not signed with the assumed role"
    );
    assert!(url.contains("X-Amz-Security-Token="));
    assert!(!url.contains(&f.real.access_key_id));
    assert!(!url.contains(&issued.keys.secret_access_key));
    assert!(logs.contents().contains("rule=owner"));
    logs.assert_absent(&[
        issued.keys.access_key_id.as_str(),
        issued.keys.secret_access_key.as_str(),
        encoded,
        token.as_str(),
    ]);
}

#[tokio::test]
async fn an_eks_token_for_a_role_arn_that_is_not_configured_is_not_allowed() {
    let f = Fixture::new().await;
    let EksToken::Refused { status, message } = f
        .eks_token(Some("arn:aws:iam::123456789012:role/Other"))
        .await
    else {
        panic!("a token was issued");
    };
    assert_eq!(status, 403);
    assert!(message.contains("aws_assume_role"), "{message}");
    assert!(
        message.contains("credshim docs troubleshooting#not_allowed"),
        "{message}"
    );
    assert!(f.mock.assume_role_calls().is_empty());
}

#[tokio::test]
async fn an_assumed_role_is_refused_while_its_source_is_switched_off() {
    let f = Fixture::new().await;
    let (status, answer) = f.assume_role(OWNER_ARN, "").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    f.switches
        .lower(
            "admin",
            Some(Duration::from_secs(60)),
            None,
            std::time::SystemTime::now(),
        )
        .unwrap();

    let (status, body) = f
        .sts(
            OWNER_DUMMY,
            Some(credshim_aws::assume::DUMMY_SESSION_TOKEN),
            "Action=GetCallerIdentity&Version=2011-06-15",
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("CredShimRuleSwitchedOff"), "{body}");
    assert!(body.contains("(switch \"admin\")"), "{body}");

    let EksToken::Refused { status, message } = f.eks_token(Some(OWNER_ARN)).await else {
        panic!("a token was issued while the source is off");
    };
    assert_eq!(status, 403);
    assert!(message.contains("(switch \"admin\")"), "{message}");
    assert_eq!(f.mock.assume_role_calls().len(), 1);
}
