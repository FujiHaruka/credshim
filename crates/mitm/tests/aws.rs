mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{connect, read_head, tls_over};
use credshim_aws::{Aws, AwsCredentials, AwsKeySpec, AwsRule, Signer};
use credshim_core::{InjectSpec, Injector, RuleSet, RuleSpec, Secrets, State, Switches};
use credshim_mitm::{CertificateAuthority, Intercept, Proxy, ProxyConfig, TestingHooks, Upstream};
use credshim_testkit::aws::{UNSIGNED_PAYLOAD, client_sign};
use credshim_testkit::{
    AwsKeys, ClientPayload, LeafCert, MockAws, MockUpstream, TestCa, capture_logs, fake_secret,
    install_crypto_provider, pattern,
};
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue, StatusCode};
use rustls::RootCertStore;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const REGION: &str = "ap-northeast-1";
const STS: &str = "sts.ap-northeast-1.amazonaws.com";
const DYNAMODB: &str = "dynamodb.ap-northeast-1.amazonaws.com";
const LAMBDA: &str = "lambda.ap-northeast-1.amazonaws.com";
const BUCKET: &str = "credshim-bucket";
const S3: &str = "credshim-bucket.s3.ap-northeast-1.amazonaws.com";
const IAM: &str = "iam.amazonaws.com";
const COGNITO: &str = "cognito-identity.ap-northeast-1.amazonaws.com";
const EKS: &str = "eks.ap-northeast-1.amazonaws.com";
const EKS_CLUSTER: &str = "a95fbc8b5e2c1d3f4a5b6c7d8e9f0a1b.gr7.ap-northeast-1.eks.amazonaws.com";
const EKS_OIDC: &str = "oidc.eks.ap-northeast-1.amazonaws.com";
const SSMMESSAGES: &str = "ssmmessages.ap-northeast-1.amazonaws.com";
const DATA_CHANNEL: &str =
    "/v1/data-channel/user@example.com-0123456789abcdef?role=publish_subscribe&cell-number=AAEAAQ";
const OPENAI: &str = "api.openai.com";
const AWS_HOSTS: [&str; 8] = [STS, DYNAMODB, LAMBDA, S3, IAM, COGNITO, EKS, SSMMESSAGES];

const DUMMY: &str = "CREDSHIMDUMMYAWSACCESSKEY0001";
const OPENAI_DUMMY: &str = "sk-credshim-openai-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MAX_BODY: usize = 64 * 1024;

struct Fixture {
    proxy: Proxy,
    dev_ca: Arc<CertificateAuthority>,
    mock: MockAws,
    other: MockUpstream,
    cluster_ca: TestCa,
    cluster_leaf: LeafCert,
    _cluster: MockUpstream,
    real: AwsKeys,
    dummy: AwsKeys,
    switches: Arc<Switches>,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_rule(|_| {}).await
    }

    async fn with_rule(tweak: impl FnOnce(&mut AwsKeySpec)) -> Self {
        Self::build(tweak, false).await
    }

    async fn with_takeover() -> Self {
        Self::build(|_| {}, true).await
    }

    async fn build(tweak: impl FnOnce(&mut AwsKeySpec), takeover: bool) -> Self {
        install_crypto_provider();
        let upstream_ca = TestCa::new();
        let real = AwsKeys {
            access_key_id: format!("AKIA{}", fake_secret("akid")),
            secret_access_key: fake_secret("aws-secret"),
        };
        let dummy = AwsKeys {
            access_key_id: DUMMY.to_string(),
            secret_access_key: "credshim-dummy-secret-not-sent".to_string(),
        };
        let mock = MockAws::start(upstream_ca.issue(&AWS_HOSTS), real.clone()).await;
        let other = MockUpstream::https(upstream_ca.issue(&[OPENAI]))
            .start()
            .await;
        let cluster_ca = TestCa::with_name("kubernetes");
        let cluster_leaf = cluster_ca.issue(&[EKS_CLUSTER, EKS_OIDC]);
        let cluster = MockUpstream::https(cluster_leaf.clone()).start().await;
        let dir = tempfile::tempdir().unwrap();
        let dev_ca = Arc::new(CertificateAuthority::init(dir.path()).unwrap());
        let mut overrides: std::collections::HashMap<String, std::net::SocketAddr> = AWS_HOSTS
            .iter()
            .map(|host| (host.to_string(), mock.addr()))
            .collect();
        overrides.insert(OPENAI.to_string(), other.addr());
        overrides.insert(EKS_CLUSTER.to_string(), cluster.addr());
        overrides.insert(EKS_OIDC.to_string(), cluster.addr());
        let upstream = Upstream::with_testing_hooks(TestingHooks {
            extra_trust_anchors: vec![upstream_ca.cert_der()],
            resolve_overrides: overrides,
        })
        .unwrap();

        let mut spec = AwsKeySpec {
            name: "aws-dev".into(),
            dummy_access_key_id: Some(DUMMY.into()),
            access_key_id: "aws-dev-akid".into(),
            secret_access_key: "aws-dev-secret".into(),
            services: Some(vec![
                "sts".into(),
                "s3".into(),
                "dynamodb".into(),
                "iam".into(),
            ]),
            regions: None,
            operations: None,
            eks_clusters: None,
            limits: Default::default(),
            off_by_default: false,
            takes_over: None,
        };
        tweak(&mut spec);
        let mut specs = vec![spec.clone()];
        if takeover {
            specs.push(AwsKeySpec {
                name: "aws-admin".into(),
                dummy_access_key_id: None,
                takes_over: Some("aws-dev".into()),
                off_by_default: true,
                ..spec
            });
        }
        let rules = AwsRule::from_specs(&specs).unwrap();
        let credentials = |keys: &AwsKeys| {
            AwsCredentials::new(
                SecretString::from(keys.access_key_id.as_str()),
                SecretString::from(keys.secret_access_key.as_str()),
                None,
            )
            .unwrap()
        };
        let mut signer = Signer::default();
        if takeover {
            let weak = AwsKeys {
                access_key_id: format!("AKIA{}", fake_secret("weak-akid")),
                secret_access_key: fake_secret("weak-secret"),
            };
            signer.insert("aws-dev", DUMMY, credentials(&weak));
            signer.insert("aws-admin", DUMMY, credentials(&real));
        } else {
            signer.insert("aws-dev", DUMMY, credentials(&real));
        }
        let scrub = signer.scrub_pairs();
        let switches = Arc::new(Switches::default());
        switches.declare(
            [
                ("aws-dev".to_string(), State::On),
                ("aws-admin".to_string(), State::Off),
            ]
            .into(),
        );
        let aws = Arc::new(
            Aws::new(rules, signer)
                .with_max_body(MAX_BODY)
                .with_switches(switches.clone()),
        );

        let core = RuleSet::new(vec![RuleSpec {
            name: "openai".into(),
            host: OPENAI.into(),
            port: None,
            path_prefix: None,
            allow_methods: None,
            allow_paths: None,
            limits: Default::default(),
            base_url_prefix: None,
            env: None,
            extra_hosts: Vec::new(),
            secret: "openai".into(),
            dummy: Some(OPENAI_DUMMY.into()),
            inject: InjectSpec {
                header: Some("authorization".into()),
                ..InjectSpec::default()
            },
            off_by_default: false,
            without_dummy: false,
        }])
        .unwrap();
        let mut secrets = Secrets::new();
        secrets.insert("openai", SecretString::from(fake_secret("openai")));
        let injector = Arc::new(Injector::new(core, secrets).unwrap().also_scrub(scrub));

        let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap());
        config.intercept = Some(
            Intercept::new(dev_ca.clone(), injector.rules().hosts())
                .with_domains([credshim_aws::AWS_DOMAIN]),
        );
        config.injector = injector;
        config.aws = Some(aws);
        let proxy = Proxy::bind(config, upstream).await.unwrap();
        Self {
            proxy,
            dev_ca,
            mock,
            other,
            cluster_ca,
            cluster_leaf,
            _cluster: cluster,
            real,
            dummy,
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

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.dev_ca.cert_der().clone()).unwrap();
        roots
    }

    async fn send(
        &self,
        method: &str,
        host: &str,
        path: &str,
        service: &str,
        mut headers: HeaderMap,
        body: Body,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let url = format!("https://{host}{path}");
        let (payload, body) = match &body {
            Body::Hashed(bytes) => (ClientPayload::Bytes(bytes), bytes.clone()),
            Body::Unsigned(bytes) => (ClientPayload::Unsigned, bytes.clone()),
        };
        client_sign(
            method,
            &url,
            &mut headers,
            payload,
            &self.dummy,
            REGION,
            service,
        );
        let response = self
            .client()
            .request(method.parse().unwrap(), &url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        (status, headers, response.bytes().await.unwrap())
    }

    async fn query(&self, host: &str, service: &str, form: &str) -> (StatusCode, Bytes) {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
        );
        let body = form.as_bytes().to_vec();
        let (status, _, bytes) = self
            .send(
                "POST",
                host,
                "/",
                service,
                headers,
                Body::Hashed(body.clone()),
            )
            .await;
        (status, bytes)
    }

    async fn open_data_channel(
        &self,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
        tokio_tungstenite::tungstenite::Error,
    > {
        let url = format!("https://{SSMMESSAGES}{DATA_CHANNEL}");
        let mut headers = HeaderMap::new();
        client_sign(
            "GET",
            &url,
            &mut headers,
            ClientPayload::Bytes(b""),
            &self.dummy,
            REGION,
            "ssmmessages",
        );
        let (tcp, head) = connect(self.proxy.local_addr(), &format!("{SSMMESSAGES}:443")).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let tls = tls_over(tcp, self.roots(), SSMMESSAGES, true)
            .await
            .unwrap();
        let mut request = format!("wss://{SSMMESSAGES}{DATA_CHANNEL}")
            .into_client_request()
            .unwrap();
        request.headers_mut().extend(headers);
        tokio_tungstenite::client_async(request, tls)
            .await
            .map(|(ws, _)| ws)
    }

    fn verified(&self) -> usize {
        self.mock
            .requests()
            .iter()
            .filter(|request| request.verdict.is_ok())
            .count()
    }

    fn secrets(&self) -> [&str; 2] {
        [&self.real.access_key_id, &self.real.secret_access_key]
    }
}

enum Body {
    Hashed(Vec<u8>),
    Unsigned(Vec<u8>),
}

fn text(bytes: &Bytes) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn query_protocol_request_signed_with_the_dummy_is_resigned_and_echoes_are_scrubbed() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let (status, body) = f
        .query(STS, "sts", "Action=GetCallerIdentity&Version=2011-06-15")
        .await;
    assert_eq!(status, StatusCode::OK, "{}", text(&body));
    let body = text(&body);
    assert!(body.contains("<Account>123456789012</Account>"), "{body}");
    assert!(body.contains(DUMMY), "{body}");
    assert!(!body.contains(&f.real.access_key_id), "{body}");
    let requests = f.mock.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].verdict, Ok(()));
    let auth = requests[0].headers["authorization"].to_str().unwrap();
    assert!(auth.contains(&format!("Credential={}/", f.real.access_key_id)));
    let contents = logs.contents();
    assert!(contents.contains("service=sts"), "{contents}");
    assert!(contents.contains("region=ap-northeast-1"), "{contents}");
    assert!(
        contents.contains("operation=GetCallerIdentity"),
        "{contents}"
    );
    assert!(contents.contains("decision=\"resign\""), "{contents}");
    logs.assert_absent(&f.secrets());
}

#[tokio::test]
async fn a_role_that_takes_over_signs_with_its_own_keys_only_while_it_is_on() {
    let logs = capture_logs();
    let f = Fixture::with_takeover().await;
    let call = || f.query(STS, "sts", "Action=GetCallerIdentity&Version=2011-06-15");

    let (weak, _) = call().await;
    f.switches
        .set(
            "aws-admin",
            State::On,
            Some(Duration::from_secs(60)),
            None,
            std::time::SystemTime::now(),
        )
        .unwrap();
    let (taken_over, body) = call().await;
    f.switches
        .set(
            "aws-admin",
            State::Off,
            None,
            None,
            std::time::SystemTime::now(),
        )
        .unwrap();
    let (back, _) = call().await;

    assert_ne!(weak, StatusCode::OK);
    assert_eq!(taken_over, StatusCode::OK, "{}", text(&body));
    assert_ne!(back, StatusCode::OK);
    let verdicts: Vec<bool> = f
        .mock
        .requests()
        .iter()
        .map(|request| request.verdict.is_ok())
        .collect();
    assert_eq!(verdicts, [false, true, false]);
    let contents = logs.contents();
    assert!(
        contents.contains("rules=aws-admin decision=\"resign\""),
        "{contents}"
    );
    logs.assert_absent(&f.secrets());
}

#[tokio::test]
async fn json_protocol_request_is_resigned() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        HeaderValue::from_static("application/x-amz-json-1.0"),
    );
    headers.insert(
        "x-amz-target",
        HeaderValue::from_static("DynamoDB_20120810.ListTables"),
    );
    let body = b"{}".to_vec();
    let (status, _, bytes) = f
        .send(
            "POST",
            DYNAMODB,
            "/",
            "dynamodb",
            headers,
            Body::Hashed(body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", text(&bytes));
    assert_eq!(text(&bytes), "{\"TableNames\":[\"credshim\"]}");
    assert_eq!(f.verified(), 1);
    assert!(logs.contents().contains("operation=ListTables"));
    logs.assert_absent(&f.secrets());
}

#[tokio::test]
async fn rest_xml_s3_requests_are_resigned_with_their_declared_payload_hash() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let object = "日本語 と spaces.txt";
    let path = format!(
        "/{}",
        percent_encoding::utf8_percent_encode(object, percent_encoding::NON_ALPHANUMERIC)
    );
    let content = b"hello from credshim".to_vec();
    let (status, headers, bytes) = f
        .send(
            "PUT",
            S3,
            &path,
            "s3",
            HeaderMap::new(),
            Body::Hashed(content.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", text(&bytes));
    assert!(headers.contains_key("etag"));
    assert_eq!(f.mock.object(BUCKET, object), Some(content.clone()));

    let (status, _, bytes) = f
        .send(
            "GET",
            S3,
            "/?list-type=2&prefix=",
            "s3",
            HeaderMap::new(),
            Body::Hashed(Vec::new()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{}", text(&bytes));
    assert!(text(&bytes).contains("<ListBucketResult"));

    let (status, _, bytes) = f
        .send(
            "GET",
            S3,
            &path,
            "s3",
            HeaderMap::new(),
            Body::Unsigned(Vec::new()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes.as_ref(), content.as_slice());
    assert_eq!(f.verified(), 3);
    logs.assert_absent(&f.secrets());
}

const PHASE_LIMIT: Duration = Duration::from_secs(30);

fn aws_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(64 * 1024) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\nx-amz-checksum-crc64nvme:AAAAAAAAAAA=\r\n\r\n");
    out
}

#[tokio::test]
async fn s3_aws_chunked_upload_with_expect_continue_streams_past_the_body_limit() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let data: Vec<u8> = (0..2 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let encoded = aws_chunked(&data);
    let mut headers = HeaderMap::new();
    headers.insert("content-encoding", HeaderValue::from_static("aws-chunked"));
    headers.insert(
        "x-amz-decoded-content-length",
        HeaderValue::from(data.len()),
    );
    headers.insert(
        "x-amz-trailer",
        HeaderValue::from_static("x-amz-checksum-crc64nvme"),
    );
    let url = format!("https://{S3}/big.bin");
    client_sign(
        "PUT",
        &url,
        &mut headers,
        ClientPayload::StreamingUnsignedTrailer,
        &f.dummy,
        REGION,
        "s3",
    );
    let mut head = format!("PUT /big.bin HTTP/1.1\r\nhost: {S3}\r\n");
    for (name, value) in &headers {
        head.push_str(&format!("{name}: {}\r\n", value.to_str().unwrap()));
    }
    head.push_str("expect: 100-continue\r\ntransfer-encoding: chunked\r\n\r\n");

    let (tcp, connected) = connect(f.proxy.local_addr(), &format!("{S3}:443")).await;
    assert!(connected.starts_with("HTTP/1.1 200"), "{connected}");
    let mut tls = tls_over(tcp, f.roots(), S3, true).await.unwrap();
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let interim = timeout(PHASE_LIMIT, read_head(&mut tls))
        .await
        .expect("no 100 Continue after the request head");
    assert!(interim.starts_with("HTTP/1.1 100"), "{interim}");
    timeout(PHASE_LIMIT, async {
        for piece in encoded.chunks(256 * 1024) {
            tls.write_all(format!("{:x}\r\n", piece.len()).as_bytes())
                .await
                .unwrap();
            tls.write_all(piece).await.unwrap();
            tls.write_all(b"\r\n").await.unwrap();
        }
        tls.write_all(b"0\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
    })
    .await
    .expect("the proxy stopped reading the request body");
    let response = timeout(PHASE_LIMIT, read_head(&mut tls))
        .await
        .expect("no response after the whole request body was sent");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(f.mock.object(BUCKET, "big.bin"), Some(data));
    assert_eq!(f.verified(), 1);
    logs.assert_absent(&f.secrets());
}

#[tokio::test]
async fn s3_download_streams_a_large_object_intact() {
    let f = Fixture::new().await;
    let len = 24 * 1024 * 1024u64;
    let url = format!("https://{S3}/generated/{len}");
    let mut headers = HeaderMap::new();
    client_sign(
        "GET",
        &url,
        &mut headers,
        ClientPayload::Bytes(b""),
        &f.dummy,
        REGION,
        "s3",
    );
    let response = f.client().get(&url).headers(headers).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.unwrap();
        total += chunk.len() as u64;
        hasher.update(&chunk);
    }
    assert_eq!(total, len);
    assert_eq!(hex::encode(hasher.finalize()), pattern::sha256_hex(len));
}

#[tokio::test]
async fn signed_chunk_uploads_and_oversized_non_s3_bodies_never_reach_aws() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-amz-content-sha256",
        HeaderValue::from_static("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
    );
    let url = format!("https://{S3}/signed.bin");
    client_sign(
        "PUT",
        &url,
        &mut headers,
        ClientPayload::Unsigned,
        &f.dummy,
        REGION,
        "s3",
    );
    headers.insert(
        "x-amz-content-sha256",
        HeaderValue::from_static("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
    );
    let response = f
        .client()
        .put(&url)
        .headers(headers)
        .body("0;chunk-signature=00\r\n\r\n")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let form = format!("Action=GetCallerIdentity&Pad={}", "x".repeat(MAX_BODY + 1));
    let (status, _) = f.query(STS, "sts", &form).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(f.mock.requests().is_empty());
    let contents = logs.contents();
    assert!(contents.contains("reason=\"signed_chunks\""), "{contents}");
    assert!(contents.contains("reason=\"body_too_large\""), "{contents}");
}

#[tokio::test]
async fn dummy_sent_outside_aws_is_refused_before_leaving_the_proxy() {
    let f = Fixture::new().await;
    let mut headers = HeaderMap::new();
    client_sign(
        "GET",
        &format!("https://{OPENAI}/v1/models"),
        &mut headers,
        ClientPayload::Bytes(b""),
        &f.dummy,
        REGION,
        "sts",
    );
    let response = f
        .client()
        .get(format!("https://{OPENAI}/v1/models"))
        .headers(headers.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(f.other.requests().is_empty());

    let plain = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{}", f.proxy.local_addr())).unwrap())
        .build()
        .unwrap()
        .get(format!("http://{STS}/"))
        .headers(headers)
        .send()
        .await
        .unwrap();
    assert_eq!(plain.status(), StatusCode::FORBIDDEN);
    assert!(f.mock.requests().is_empty());
}

#[tokio::test]
async fn credential_issuing_operations_are_refused() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    for form in [
        "Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fx&RoleSessionName=s",
        "Action=GetSessionToken",
        "Action=GetFederationToken&Name=x",
    ] {
        let (status, _) = f.query(STS, "sts", form).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{form}");
    }
    let (status, _) = f
        .query(IAM, "iam", "Action=CreateAccessKey&UserName=x")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = f
        .send(
            "GET",
            S3,
            "/?session",
            "s3",
            HeaderMap::new(),
            Body::Hashed(Vec::new()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(f.mock.requests().is_empty());
    assert!(logs.contents().contains("reason=\"credential_operation\""));
}

#[tokio::test]
async fn unsigned_credential_apis_are_refused_without_any_rule_matching() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let client = f.client();
    for body in [
        "Action=AssumeRoleWithWebIdentity&RoleArn=x&WebIdentityToken=t",
        "Action=AssumeRoleWithSAML&SAMLAssertion=x",
    ] {
        let response = client
            .post(format!("https://{STS}/"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{body}");
    }
    let response = client
        .post(format!("https://{COGNITO}/"))
        .header(
            "x-amz-target",
            "AWSCognitoIdentityService.GetCredentialsForIdentity",
        )
        .body("{\"IdentityId\":\"x\"}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(f.mock.requests().is_empty());

    for host in [
        "oidc.ap-northeast-1.amazonaws.com",
        "portal.sso.ap-northeast-1.amazonaws.com",
        "ap-northeast-1.signin.aws.amazon.com",
        "ap-northeast-1.oauth.signin.aws",
    ] {
        for target in [
            host.to_string(),
            format!("{host}."),
            format!("{}.", host.to_uppercase()),
        ] {
            let (_, head) = connect(f.proxy.local_addr(), &format!("{target}:443")).await;
            assert!(head.starts_with("HTTP/1.1 403"), "{target}: {head}");
            let head = forward_head(f.proxy.local_addr(), &target).await;
            assert!(head.starts_with("HTTP/1.1 403"), "{target}: {head}");
        }
    }
    let contents = logs.contents();
    assert!(contents.contains("reason=\"unsigned_credential_operation\""));
    assert!(contents.contains("reason=\"sso_oidc\""));

    let response = client
        .post(format!("https://{STS}/"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("Action=GetCallerIdentity")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(f.mock.requests().len(), 1);
    assert!(f.mock.requests()[0].verdict.is_err());
}

#[tokio::test]
async fn services_outside_the_rule_are_refused() {
    let f = Fixture::new().await;
    let body = b"{}".to_vec();
    let (status, _, refusal) = f
        .send(
            "GET",
            LAMBDA,
            "/2015-03-31/functions/",
            "lambda",
            HeaderMap::new(),
            Body::Hashed(body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(f.mock.requests().is_empty());
    let refusal = text(&refusal);
    assert!(
        refusal.contains("the service is not in the rule's services (request: service lambda, region ap-northeast-1"),
        "{refusal}"
    );
}

#[tokio::test]
async fn a_scope_that_names_another_service_or_region_is_never_resigned() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let (status, _) = f.query(STS, "dynamodb", "Action=GetCallerIdentity").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(f.mock.requests().is_empty());
    assert!(logs.contents().contains("reason=\"endpoint_mismatch\""));
}

#[tokio::test]
async fn unsigned_s3_payload_marker_is_forwarded_verbatim() {
    let f = Fixture::new().await;
    let content = b"unsigned body".to_vec();
    let url = format!("https://{S3}/unsigned.txt");
    let mut headers = HeaderMap::new();
    client_sign(
        "PUT",
        &url,
        &mut headers,
        ClientPayload::Unsigned,
        &f.dummy,
        REGION,
        "s3",
    );
    assert_eq!(headers["x-amz-content-sha256"], UNSIGNED_PAYLOAD);
    let response = f
        .client()
        .put(&url)
        .headers(headers)
        .body(content.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(f.mock.object(BUCKET, "unsigned.txt"), Some(content));
}

#[tokio::test]
async fn aws_hosts_without_a_dummy_pass_through_untouched() {
    let f = Fixture::new().await;
    let mut headers = HeaderMap::new();
    let other = AwsKeys {
        access_key_id: "AKIAOTHERKEYNOTMANAGED".into(),
        secret_access_key: "other".into(),
    };
    let body = b"{}".to_vec();
    let url = format!("https://{DYNAMODB}/");
    headers.insert(
        "x-amz-target",
        HeaderValue::from_static("DynamoDB_20120810.ListTables"),
    );
    client_sign(
        "POST",
        &url,
        &mut headers,
        ClientPayload::Bytes(&body),
        &other,
        REGION,
        "dynamodb",
    );
    let sent = headers["authorization"].clone();
    let response = f
        .client()
        .post(&url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let requests = f.mock.requests();
    assert_eq!(requests[0].headers["authorization"], sent);
}

#[tokio::test]
async fn eks_cluster_and_oidc_issuer_hosts_are_tunnelled_not_intercepted() {
    let f = Fixture::new().await;

    for host in [EKS_CLUSTER, EKS_OIDC] {
        let (tcp, head) = connect(f.proxy.local_addr(), &format!("{host}:443")).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{host}: {head}");
        let tls = tls_over(tcp, f.cluster_ca.root_store(), host, true)
            .await
            .unwrap_or_else(|err| panic!("{host} was not tunnelled: {err}"));
        assert_eq!(
            tls.get_ref().1.peer_certificates().unwrap()[0],
            f.cluster_leaf.cert_der
        );
    }

    for host in [EKS, STS] {
        let (tcp, head) = connect(f.proxy.local_addr(), &format!("{host}:443")).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        tls_over(tcp, f.roots(), host, true)
            .await
            .unwrap_or_else(|err| panic!("{host} was not served a dev CA leaf: {err}"));
    }
}

#[tokio::test]
async fn operations_outside_the_allow_list_are_refused_with_an_aws_error() {
    let logs = capture_logs();
    let f = Fixture::with_rule(|spec| {
        spec.operations = Some(vec![
            "sts:GetCallerIdentity".into(),
            "s3:GetObject".into(),
            "s3:ListObjects*".into(),
        ]);
    })
    .await;
    let (status, body) = f
        .query(STS, "sts", "Action=GetCallerIdentity&Version=2011-06-15")
        .await;
    assert_eq!(status, StatusCode::OK, "{}", text(&body));

    let mut headers = HeaderMap::new();
    headers.insert(
        "x-amz-target",
        HeaderValue::from_static("DynamoDB_20120810.ListTables"),
    );
    let (status, response_headers, body) = f
        .send(
            "POST",
            DYNAMODB,
            "/",
            "dynamodb",
            headers,
            Body::Hashed(b"{}".to_vec()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        response_headers["x-amzn-errortype"],
        "CredShimOperationNotAllowed"
    );
    assert!(
        text(&body).contains("dynamodb:ListTables is not in the operations of AWS rule"),
        "{}",
        text(&body)
    );
    assert_eq!(response_headers["credshim-error"], "not_allowed");
    assert!(response_headers.contains_key("credshim-request-id"));
    let message: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        message["message"]
            .as_str()
            .unwrap()
            .ends_with("docs: credshim docs troubleshooting#not_allowed)"),
        "{message}"
    );

    f.mock.put_object(BUCKET, "kept.txt", b"kept".to_vec());
    let get = |path: &'static str| {
        f.send(
            "GET",
            S3,
            path,
            "s3",
            HeaderMap::new(),
            Body::Hashed(Vec::new()),
        )
    };
    assert_eq!(get("/kept.txt").await.0, StatusCode::OK);
    assert_eq!(get("/?list-type=2&prefix=").await.0, StatusCode::OK);
    let (status, _, body) = get("/kept.txt?acl").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text(&body).contains("<Code>CredShimOperationNotAllowed</Code>"));
    let (status, _, _) = f
        .send(
            "PUT",
            S3,
            "/new.txt",
            "s3",
            HeaderMap::new(),
            Body::Hashed(b"new".to_vec()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.mock.object(BUCKET, "new.txt"), None);
    let (status, _) = f
        .query(
            STS,
            "sts",
            "Action=GetCallerIdentity&Action=GetAccessKeyInfo",
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    assert_eq!(f.verified(), 3);
    let contents = logs.contents();
    assert!(
        contents.contains("reason=\"operation_not_allowed\""),
        "{contents}"
    );
    assert!(contents.contains("operation=PutObject"), "{contents}");
    assert!(contents.contains("operation=GetObjectAcl"), "{contents}");
    assert!(contents.contains("decision=\"not_allowed\""), "{contents}");
    logs.assert_absent(&f.secrets());
}

#[tokio::test]
async fn requests_over_a_rule_limit_get_429_and_never_reach_aws() {
    let logs = capture_logs();
    let f = Fixture::with_rule(|spec| {
        spec.limits.per_minute = Some(2);
    })
    .await;
    for _ in 0..2 {
        let (status, body) = f.query(STS, "sts", "Action=GetCallerIdentity").await;
        assert_eq!(status, StatusCode::OK, "{}", text(&body));
    }
    let (status, body) = f.query(STS, "sts", "Action=GetCallerIdentity").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        text(&body).contains("CredShimLimitExceeded"),
        "{}",
        text(&body)
    );
    assert_eq!(f.mock.requests().len(), 2);
    let contents = logs.contents();
    assert!(contents.contains("decision=\"limited\""), "{contents}");
    assert!(contents.contains("reason=\"limited\""), "{contents}");
}

async fn forward_head(proxy: std::net::SocketAddr, host: &str) -> String {
    let mut tcp = tokio::net::TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    read_head(&mut tcp).await
}

#[tokio::test]
async fn the_session_manager_data_channel_is_resigned_and_relayed_as_a_websocket() {
    let logs = capture_logs();
    let f = Fixture::with_rule(|spec| {
        spec.services = Some(vec!["ssm".into(), "ssmmessages".into()]);
        spec.operations = Some(vec![
            "ssm:StartSession".into(),
            "ssmmessages:OpenDataChannel".into(),
        ]);
    })
    .await;

    let mut ws = f.open_data_channel().await.unwrap();
    for message in [
        Message::binary(b"\x00tunnel".to_vec()),
        Message::text("ping"),
    ] {
        ws.send(message.clone()).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap(), message);
    }
    ws.close(None).await.unwrap();

    let requests = f.mock.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].verdict, Ok(()));
    assert_eq!(
        requests[0].uri.path_and_query().unwrap().as_str(),
        DATA_CHANNEL
    );
    logs.assert_absent(&f.secrets());
}

#[tokio::test]
async fn a_signed_data_channel_outside_the_allow_list_never_reaches_aws() {
    let f = Fixture::with_rule(|spec| {
        spec.services = Some(vec!["ssm".into(), "ssmmessages".into()]);
        spec.operations = Some(vec!["ssm:StartSession".into()]);
    })
    .await;

    let err = f.open_data_channel().await.err().unwrap();

    let response = match err {
        tokio_tungstenite::tungstenite::Error::Http(response) => response,
        other => panic!("expected an HTTP refusal, got {other}"),
    };
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()["x-amzn-errortype"],
        "CredShimOperationNotAllowed"
    );
    assert!(f.mock.requests().is_empty());
}

#[tokio::test]
async fn a_signed_accept_encoding_still_matches_the_signature_aws_checks() {
    let f = Fixture::new().await;
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        HeaderValue::from_static("application/x-amz-json-1.0"),
    );
    headers.insert(
        "x-amz-target",
        HeaderValue::from_static("DynamoDB_20120810.ListTables"),
    );
    headers.insert("accept-encoding", HeaderValue::from_static("gzip"));

    let (status, _, bytes) = f
        .send(
            "POST",
            DYNAMODB,
            "/",
            "dynamodb",
            headers,
            Body::Hashed(b"{}".to_vec()),
        )
        .await;

    let requests = f.mock.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].headers["accept-encoding"], "identity");
    assert!(
        requests[0].headers["authorization"]
            .to_str()
            .unwrap()
            .contains("accept-encoding")
    );
    assert_eq!(requests[0].verdict, Ok(()));
    assert_eq!(status, StatusCode::OK, "{}", text(&bytes));
}
