use std::time::SystemTime;

use base64::Engine;
use credshim_aws::eks::{self, ApiVersion};
use credshim_aws::{AwsCredentials, AwsKeySpec, AwsRule, AwsRuleError, Reason};
use secrecy::{ExposeSecret, SecretString};
use time::macros::datetime;

const AKID: &str = "AKIAFAKEREALKEY00001";
const SECRET: &str = "fake/secret+key0000000000000000000000000";
const SESSION_TOKEN: &str = "FAKESESSIONTOKEN/with+chars=";
const CLUSTER: &str = "ctx-eks-cluster";
const REGION: &str = "ap-northeast-1";

const GOLDEN: &str = "k8s-aws-v1.aHR0cHM6Ly9zdHMuYXAtbm9ydGhlYXN0LTEuYW1hem9uYXdzLmNvbS8_QWN0aW9uPUdldENhbGxlcklkZW50aXR5JlZlcnNpb249MjAxMS0wNi0xNSZYLUFtei1BbGdvcml0aG09QVdTNC1ITUFDLVNIQTI1NiZYLUFtei1DcmVkZW50aWFsPUFLSUFGQUtFUkVBTEtFWTAwMDAxJTJGMjAyNjEyMTAlMkZhcC1ub3J0aGVhc3QtMSUyRnN0cyUyRmF3czRfcmVxdWVzdCZYLUFtei1EYXRlPTIwMjYxMjEwVDAxMDIwM1omWC1BbXotRXhwaXJlcz02MCZYLUFtei1TaWduZWRIZWFkZXJzPWhvc3QlM0J4LWs4cy1hd3MtaWQmWC1BbXotU2lnbmF0dXJlPTNlYTY1YzEwMTIzYzYxN2QyNjBmZWRjN2VhZjc2MDdiNDk4ZjE5ODk5OTkwYWQ4ZTZhNjEzNGJmYmNiYWE1YmI";

const GOLDEN_WITH_SESSION_TOKEN: &str = "k8s-aws-v1.aHR0cHM6Ly9zdHMuYXAtbm9ydGhlYXN0LTEuYW1hem9uYXdzLmNvbS8_QWN0aW9uPUdldENhbGxlcklkZW50aXR5JlZlcnNpb249MjAxMS0wNi0xNSZYLUFtei1BbGdvcml0aG09QVdTNC1ITUFDLVNIQTI1NiZYLUFtei1DcmVkZW50aWFsPUFLSUFGQUtFUkVBTEtFWTAwMDAxJTJGMjAyNjEyMTAlMkZhcC1ub3J0aGVhc3QtMSUyRnN0cyUyRmF3czRfcmVxdWVzdCZYLUFtei1EYXRlPTIwMjYxMjEwVDAxMDIwM1omWC1BbXotRXhwaXJlcz02MCZYLUFtei1TaWduZWRIZWFkZXJzPWhvc3QlM0J4LWs4cy1hd3MtaWQmWC1BbXotU2VjdXJpdHktVG9rZW49RkFLRVNFU1NJT05UT0tFTiUyRndpdGglMkJjaGFycyUzRCZYLUFtei1TaWduYXR1cmU9MjRhYTM5NjkzYzU0ZGNiODdmMTEzN2JiZmRkZjI1MmYwMjJlMzM0ZTUyNDFkYTkxNGMxZDIzZDI4NmQxMzdlNQ";

fn signed_at() -> SystemTime {
    datetime!(2026-12-10 01:02:03 UTC).into()
}

fn credentials(session_token: Option<&str>) -> AwsCredentials {
    AwsCredentials::new(
        SecretString::from(AKID),
        SecretString::from(SECRET),
        session_token.map(SecretString::from),
    )
    .unwrap()
}

fn rule(edit: impl FnOnce(&mut AwsKeySpec)) -> Result<AwsRule, AwsRuleError> {
    let mut spec = AwsKeySpec {
        name: "dev".into(),
        dummy_access_key_id: Some("CREDSHIMDUMMYAWSKEYAAAAAAAA".into()),
        access_key_id: "dev-akid".into(),
        secret_access_key: "dev-secret".into(),
        services: None,
        regions: None,
        operations: None,
        eks_clusters: Some(vec![CLUSTER.into()]),
        limits: Default::default(),
        off_by_default: false,
        takes_over: None,
    };
    edit(&mut spec);
    AwsRule::from_specs(&[spec]).map(|mut rules| rules.remove(0))
}

#[test]
fn the_token_matches_the_aws_cli_byte_for_byte() {
    let token = eks::token(&credentials(None), CLUSTER, REGION, signed_at()).unwrap();
    assert_eq!(token.expose_secret(), GOLDEN);
}

#[test]
fn the_token_signs_the_session_token_like_the_aws_cli() {
    let token = eks::token(
        &credentials(Some(SESSION_TOKEN)),
        CLUSTER,
        REGION,
        signed_at(),
    )
    .unwrap();
    assert_eq!(token.expose_secret(), GOLDEN_WITH_SESSION_TOKEN);
}

#[test]
fn china_regions_presign_for_the_china_sts_endpoint() {
    assert_eq!(eks::sts_host(REGION), "sts.ap-northeast-1.amazonaws.com");
    assert_eq!(
        eks::sts_host("cn-north-1"),
        "sts.cn-north-1.amazonaws.com.cn"
    );
    let token = eks::token(&credentials(None), CLUSTER, "cn-north-1", signed_at()).unwrap();
    let encoded = token
        .expose_secret()
        .strip_prefix(eks::TOKEN_PREFIX)
        .unwrap();
    let url = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .unwrap(),
    )
    .unwrap();
    assert!(
        url.starts_with("https://sts.cn-north-1.amazonaws.com.cn/?Action=GetCallerIdentity&"),
        "{url}"
    );
}

#[test]
fn the_exec_credential_carries_the_token_and_expires_in_fourteen_minutes() {
    let token = SecretString::from(GOLDEN);
    let body = eks::exec_credential(&token, ApiVersion::V1Beta1, signed_at(), None);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "kind": "ExecCredential",
            "apiVersion": "client.authentication.k8s.io/v1beta1",
            "spec": {},
            "status": {
                "expirationTimestamp": "2026-12-10T01:16:03Z",
                "token": GOLDEN,
            },
        })
    );
    assert!(body.ends_with(b"\n"));
}

#[test]
fn the_exec_credential_expires_no_later_than_the_credentials_that_signed_it() {
    let token = SecretString::from(GOLDEN);
    let soon = signed_at() + std::time::Duration::from_secs(5 * 60);
    let body = eks::exec_credential(&token, ApiVersion::V1Beta1, signed_at(), Some(soon));
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        value["status"]["expirationTimestamp"],
        "2026-12-10T01:07:03Z"
    );
    let later = signed_at() + std::time::Duration::from_secs(60 * 60);
    let body = eks::exec_credential(&token, ApiVersion::V1Beta1, signed_at(), Some(later));
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        value["status"]["expirationTimestamp"],
        "2026-12-10T01:16:03Z"
    );
}

#[test]
fn api_versions_round_trip_and_unknown_ones_are_rejected() {
    for version in ApiVersion::ALL {
        assert_eq!(ApiVersion::parse(version.as_str()), Some(version));
    }
    assert_eq!(ApiVersion::default(), ApiVersion::V1Beta1);
    assert_eq!(ApiVersion::parse("client.authentication.k8s.io/v2"), None);
}

#[test]
fn cluster_names_and_regions_are_checked_before_they_reach_a_header_or_a_host() {
    assert!(eks::is_cluster_name("ctx-eks-cluster"));
    assert!(eks::is_cluster_name("A_1"));
    let longest = "a".repeat(100);
    let too_long = "a".repeat(101);
    assert!(eks::is_cluster_name(&longest));
    for bad in [
        "",
        "-x",
        "_x",
        "a b",
        "a\r\nx",
        "a.b",
        "a/b",
        too_long.as_str(),
    ] {
        assert!(!eks::is_cluster_name(bad), "{bad:?}");
    }
    assert!(eks::is_region("ap-northeast-1"));
    let long_region = "a".repeat(33);
    for bad in [
        "",
        "AP-NORTHEAST-1",
        "evil.com/",
        "us-east-1.x",
        long_region.as_str(),
    ] {
        assert!(!eks::is_region(bad), "{bad:?}");
    }
}

#[test]
fn only_listed_clusters_get_a_token() {
    let listed = rule(|_| {}).unwrap();
    assert_eq!(eks::check(&listed, CLUSTER, REGION), Ok(()));
    assert_eq!(
        eks::check(&listed, "other-cluster", REGION),
        Err(Reason::EksClusterNotAllowed)
    );
    let unlisted = rule(|spec| spec.eks_clusters = None).unwrap();
    assert!(unlisted.eks_clusters().is_empty());
    assert_eq!(
        eks::check(&unlisted, CLUSTER, REGION),
        Err(Reason::EksClusterNotAllowed)
    );
}

#[test]
fn the_rule_filters_apply_as_to_a_get_caller_identity_call() {
    let no_sts = rule(|spec| spec.services = Some(vec!["s3".into()])).unwrap();
    assert_eq!(
        eks::check(&no_sts, CLUSTER, REGION),
        Err(Reason::ServiceNotAllowed)
    );
    let other_region = rule(|spec| spec.regions = Some(vec!["us-east-1".into()])).unwrap();
    assert_eq!(
        eks::check(&other_region, CLUSTER, REGION),
        Err(Reason::RegionNotAllowed)
    );
    let no_operation = rule(|spec| spec.operations = Some(vec!["s3:GetObject".into()])).unwrap();
    assert_eq!(
        eks::check(&no_operation, CLUSTER, REGION),
        Err(Reason::OperationNotAllowed)
    );
    let allowed = rule(|spec| {
        spec.services = Some(vec!["sts".into()]);
        spec.regions = Some(vec![REGION.into()]);
        spec.operations = Some(vec!["sts:GetCallerIdentity".into()]);
    })
    .unwrap();
    assert_eq!(eks::check(&allowed, CLUSTER, REGION), Ok(()));
}

#[test]
fn eks_clusters_must_be_valid_names() {
    for bad in [vec![], vec!["bad name".to_string()], vec!["-x".to_string()]] {
        assert_eq!(
            rule(|spec| spec.eks_clusters = Some(bad)).unwrap_err(),
            AwsRuleError::InvalidEksClusters("dev".into())
        );
    }
}

#[test]
fn eks_clusters_parse_from_toml() {
    let spec: AwsKeySpec = toml::from_str(
        r#"
name = "dev"
dummy_access_key_id = "CREDSHIMDUMMYAWSKEYAAAAAAAA"
access_key_id = "dev-akid"
secret_access_key = "dev-secret"
eks_clusters = ["ctx-eks-cluster"]
"#,
    )
    .unwrap();
    assert_eq!(spec.eks_clusters, Some(vec![CLUSTER.to_string()]));
}
