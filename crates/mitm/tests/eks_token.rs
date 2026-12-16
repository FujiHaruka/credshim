use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use credshim_aws::eks::ApiVersion;
use credshim_aws::{Aws, AwsCredentials, AwsKeySpec, AwsRule, Signer};
use credshim_mitm::{
    CertificateAuthority, DOCTOR_HOST, EKS_TOKEN_PATH, EksToken, Proxy, ProxyConfig, TokenRequest,
    Upstream, fetch_eks_token,
};
use credshim_testkit::{capture_logs, fake_secret, install_crypto_provider};
use secrecy::{ExposeSecret, SecretString};

const DUMMY: &str = "CREDSHIMDUMMYAWSEKSKEY000001";
const OTHER_DUMMY: &str = "CREDSHIMDUMMYAWSNOEKSKEY0002";
const OFF_DUMMY: &str = "CREDSHIMDUMMYAWSOFFEKSKEY003";
const CLUSTER: &str = "ctx-eks-cluster";
const REGION: &str = "ap-northeast-1";
const TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    proxy: Proxy,
    ca_pem: String,
    real_akid: String,
    real_secret: String,
    _dir: tempfile::TempDir,
}

fn spec(name: &str, dummy: &str, eks_clusters: Option<Vec<String>>) -> AwsKeySpec {
    AwsKeySpec {
        name: name.into(),
        dummy_access_key_id: Some(dummy.into()),
        access_key_id: format!("{name}-akid"),
        secret_access_key: format!("{name}-secret"),
        services: None,
        regions: None,
        operations: None,
        eks_clusters,
        limits: Default::default(),
        off_by_default: false,
        takes_over: None,
    }
}

impl Fixture {
    async fn new() -> Self {
        install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(CertificateAuthority::init(dir.path()).unwrap());
        let ca_pem =
            std::fs::read_to_string(dir.path().join(credshim_mitm::ca::CERT_FILE)).unwrap();
        let real_akid = format!("AKIA{}", fake_secret("eks-akid"));
        let real_secret = fake_secret("eks-secret");
        let rules = AwsRule::from_specs(&[
            spec("eks", DUMMY, Some(vec![CLUSTER.into()])),
            spec("no-eks", OTHER_DUMMY, None),
            AwsKeySpec {
                off_by_default: true,
                ..spec("eks-off", OFF_DUMMY, Some(vec![CLUSTER.into()]))
            },
        ])
        .unwrap();
        let mut signer = Signer::default();
        for (rule, dummy) in [
            ("eks", DUMMY),
            ("no-eks", OTHER_DUMMY),
            ("eks-off", OFF_DUMMY),
        ] {
            signer.insert(
                rule,
                dummy,
                AwsCredentials::new(
                    SecretString::from(real_akid.as_str()),
                    SecretString::from(real_secret.as_str()),
                    None,
                )
                .unwrap(),
            );
        }
        let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap());
        config.doctor_ca = Some(ca);
        config.aws = Some(Arc::new(Aws::new(rules, signer)));
        let proxy = Proxy::bind(config, Upstream::new().unwrap()).await.unwrap();
        Self {
            proxy,
            ca_pem,
            real_akid,
            real_secret,
            _dir: dir,
        }
    }

    async fn token(&self, dummy: &str, cluster: &str, api_version: ApiVersion) -> EksToken {
        fetch_eks_token(
            self.proxy.local_addr(),
            &self.ca_pem,
            "test CA",
            dummy,
            &TokenRequest {
                cluster: cluster.into(),
                region: REGION.into(),
                api_version,
                role_arn: None,
            },
            TIMEOUT,
        )
        .await
        .unwrap()
    }
}

fn refused(token: EksToken) -> (u16, String) {
    match token {
        EksToken::Refused { status, message } => (status, message),
        EksToken::Issued(_) => panic!("a token was issued"),
    }
}

#[tokio::test]
async fn a_listed_cluster_gets_an_exec_credential_with_a_presigned_get_caller_identity() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let EksToken::Issued(credential) = f.token(DUMMY, CLUSTER, ApiVersion::V1).await else {
        panic!("no token");
    };
    let value: serde_json::Value = serde_json::from_str(credential.expose_secret()).unwrap();
    assert_eq!(value["kind"], "ExecCredential");
    assert_eq!(value["apiVersion"], "client.authentication.k8s.io/v1");
    assert!(
        value["status"]["expirationTimestamp"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
    let token = value["status"]["token"].as_str().unwrap().to_string();
    let encoded = token.strip_prefix("k8s-aws-v1.").unwrap();
    let url = String::from_utf8(URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
    assert!(
        url.starts_with(
            "https://sts.ap-northeast-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="
        ),
        "{url}"
    );
    assert!(url.contains(&format!("X-Amz-Credential={}%2F", f.real_akid)));
    assert!(url.contains("%2Fap-northeast-1%2Fsts%2Faws4_request"));
    assert!(url.contains("&X-Amz-Expires=60&"));
    assert!(url.contains("&X-Amz-SignedHeaders=host%3Bx-k8s-aws-id&"));
    assert!(!url.contains(DUMMY));
    assert!(!url.contains(&f.real_secret));

    let contents = logs.contents();
    assert!(contents.contains("decision=\"eks_token\""), "{contents}");
    assert!(
        contents.contains(&format!("cluster={CLUSTER}")),
        "{contents}"
    );
    logs.assert_absent(&[
        f.real_akid.as_str(),
        f.real_secret.as_str(),
        encoded,
        token.as_str(),
    ]);
}

#[tokio::test]
async fn the_api_version_defaults_to_v1beta1() {
    let f = Fixture::new().await;
    let EksToken::Issued(credential) = f.token(DUMMY, CLUSTER, ApiVersion::default()).await else {
        panic!("no token");
    };
    let value: serde_json::Value = serde_json::from_str(credential.expose_secret()).unwrap();
    assert_eq!(value["apiVersion"], "client.authentication.k8s.io/v1beta1");
}

#[tokio::test]
async fn a_cluster_outside_eks_clusters_is_refused() {
    let logs = capture_logs();
    let f = Fixture::new().await;
    let (status, message) = refused(f.token(DUMMY, "other-cluster", ApiVersion::V1).await);
    assert_eq!(status, 403);
    assert!(message.contains("eks_clusters"), "{message}");
    assert!(
        message.contains("credshim docs troubleshooting#not_allowed"),
        "{message}"
    );
    let (status, message) = refused(f.token(OTHER_DUMMY, CLUSTER, ApiVersion::V1).await);
    assert_eq!(status, 403);
    assert!(message.contains("no-eks"), "{message}");
    logs.assert_absent(&[f.real_akid.as_str(), f.real_secret.as_str()]);
}

#[tokio::test]
async fn an_unknown_dummy_is_refused() {
    let f = Fixture::new().await;
    let (status, message) = refused(
        f.token("CREDSHIMNOTADUMMYOFANYRULE01", CLUSTER, ApiVersion::V1)
            .await,
    );
    assert_eq!(status, 403);
    assert!(
        message.contains("not the dummy of any AWS rule"),
        "{message}"
    );
    assert!(
        message.contains("credshim docs troubleshooting#deny"),
        "{message}"
    );
}

#[tokio::test]
async fn an_invalid_cluster_name_is_rejected_before_any_rule_is_consulted() {
    let f = Fixture::new().await;
    let (status, message) = refused(f.token(DUMMY, "bad\r\nname", ApiVersion::V1).await);
    assert_eq!(status, 400);
    assert!(
        message.contains("credshim docs troubleshooting#rejected"),
        "{message}"
    );
}

#[tokio::test]
async fn plain_http_to_the_token_path_gets_only_the_doctor_report() {
    let f = Fixture::new().await;
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{}", f.proxy.local_addr())).unwrap())
        .build()
        .unwrap();
    let body = client
        .get(format!(
            "http://{DOCTOR_HOST}{EKS_TOKEN_PATH}?cluster={CLUSTER}&region={REGION}"
        ))
        .header("x-credshim-aws-access-key-id", DUMMY)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("\"credshim\":\"doctor\""), "{body}");
    assert!(!body.contains("k8s-aws-v1."), "{body}");
}

#[tokio::test]
async fn a_rule_that_is_switched_off_issues_no_token() {
    let f = Fixture::new().await;

    let (status, message) = refused(f.token(OFF_DUMMY, CLUSTER, ApiVersion::V1).await);

    assert_eq!(status, 403);
    assert!(
        message.contains("switched off") && message.contains("troubleshooting#off"),
        "{message}"
    );
}
