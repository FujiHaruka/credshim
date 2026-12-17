use credshim_aws::{
    AuthError, AwsAssumeRoleSpec, AwsKeySpec, AwsRule, AwsRuleError, BlockedHost, Decision,
    Payload, Reason, Scope, SigV4Auth, blocked, is_aws_host, is_passthrough_host,
};
use http::Request;
use http::request::Parts;

const DUMMY: &str = "CREDSHIMDUMMYAWSKEYAAAAAAAA";
const OTHER: &str = "CREDSHIMDUMMYAWSKEYBBBBBBBB";

fn spec(name: &str, dummy: &str) -> AwsKeySpec {
    AwsKeySpec {
        name: name.to_string(),
        dummy_access_key_id: Some(dummy.to_string()),
        access_key_id: format!("{name}-akid"),
        secret_access_key: format!("{name}-secret"),
        services: None,
        regions: None,
        operations: None,
        eks_clusters: None,
        limits: Default::default(),
        off_by_default: false,
        takes_over: None,
    }
}

fn rules() -> Vec<AwsRule> {
    AwsRule::from_specs(&[spec("dev", DUMMY)]).unwrap()
}

fn authorization(akid: &str, region: &str, service: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential={akid}/20261001/{region}/{service}/aws4_request, SignedHeaders=host;x-amz-date, Signature={}",
        "0".repeat(64)
    )
}

fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Parts {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(()).unwrap().into_parts().0
}

fn signed(method: &str, uri: &str, service: &str, extra: &[(&str, &str)]) -> Parts {
    let auth = authorization(DUMMY, "ap-northeast-1", service);
    let mut headers = vec![
        ("authorization", auth.as_str()),
        ("x-amz-date", "20261001T010203Z"),
    ];
    headers.extend_from_slice(extra);
    request(method, uri, &headers)
}

fn at(stamp: &str) -> std::time::SystemTime {
    let format = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    time::PrimitiveDateTime::parse(stamp, format)
        .unwrap()
        .assume_utc()
        .into()
}

fn reason(decision: Decision<'_>) -> Reason {
    match decision {
        Decision::Deny(denial) => denial.reason,
        other => panic!("expected a denial, got {other:?}"),
    }
}

#[test]
fn parses_the_sigv4_authorization_header() {
    let parts = signed("GET", "/", "sts", &[]);
    let auth = SigV4Auth::from_headers(&parts.headers).unwrap().unwrap();
    assert_eq!(auth.access_key_id, DUMMY);
    assert_eq!(
        auth.scope,
        Scope {
            date: "20261001".into(),
            region: "ap-northeast-1".into(),
            service: "sts".into(),
        }
    );
    assert_eq!(auth.signed_headers, ["host", "x-amz-date"]);
    assert!(
        auth.signing_time(&parts.headers, at("20261001T011000Z"))
            .is_ok()
    );
    assert_eq!(
        auth.signing_time(&parts.headers, at("20261001T012000Z")),
        Err(AuthError::ClockSkew)
    );
    assert_eq!(
        auth.signing_time(&parts.headers, at("20261001T004500Z")),
        Err(AuthError::ClockSkew)
    );
}

#[test]
fn rejects_malformed_authorization_headers() {
    for value in [
        "AWS4-HMAC-SHA256 Credential=A/20261001/r/s/aws4_request, SignedHeaders=host",
        "AWS4-HMAC-SHA256 Credential=A/2026/r/s/aws4_request, SignedHeaders=host, Signature=0",
        "AWS4-HMAC-SHA256 Credential=A/20261001/r/S3/aws4_request, SignedHeaders=host, Signature=0",
        "AWS4-HMAC-SHA256 Credential=A/20261001/r/s/aws4_request/x, SignedHeaders=host, Signature=0",
        "AWS4-HMAC-SHA256 Credential=A/20261001/r/s/aws4_request, SignedHeaders=Host, Signature=0",
        "AWS4-HMAC-SHA256 Credential=A/20261001/r/s/aws4_request, Credential=B/20261001/r/s/aws4_request, SignedHeaders=host, Signature=0",
    ] {
        let parts = request("GET", "/", &[("authorization", value)]);
        assert_eq!(
            SigV4Auth::from_headers(&parts.headers),
            Err(AuthError::Malformed),
            "{value}"
        );
    }
    let parts = request("GET", "/", &[("authorization", "Bearer abc")]);
    assert_eq!(
        SigV4Auth::from_headers(&parts.headers),
        Err(AuthError::NotSigV4)
    );
    let auth = authorization(DUMMY, "us-east-1", "sts");
    let parts = request(
        "GET",
        "/",
        &[("authorization", &auth), ("authorization", &auth)],
    );
    assert_eq!(
        SigV4Auth::from_headers(&parts.headers),
        Err(AuthError::Repeated)
    );
}

#[test]
fn signing_time_must_match_the_scope_date() {
    let auth = authorization(DUMMY, "us-east-1", "sts");
    let parts = request(
        "GET",
        "/",
        &[("authorization", &auth), ("x-amz-date", "20261002T000000Z")],
    );
    let parsed = SigV4Auth::from_headers(&parts.headers).unwrap().unwrap();
    assert_eq!(
        parsed.signing_time(&parts.headers, at("20261002T000000Z")),
        Err(AuthError::DateMismatch)
    );
    let parts = request("GET", "/", &[("authorization", &auth)]);
    assert_eq!(
        parsed.signing_time(&parts.headers, at("20261001T000000Z")),
        Err(AuthError::BadDate)
    );
}

#[test]
fn recognises_aws_and_always_blocked_hosts() {
    assert!(is_aws_host("sts.ap-northeast-1.amazonaws.com"));
    assert!(is_aws_host("bucket.s3.us-east-1.amazonaws.com"));
    assert!(!is_aws_host("amazonaws.com"));
    assert!(!is_aws_host("evilamazonaws.com"));
    assert!(!is_aws_host("amazonaws.com.evil.test"));
    for (host, expected) in [
        ("oidc.us-east-1.amazonaws.com", Some(BlockedHost::SsoOidc)),
        (
            "oidc-fips.us-east-1.amazonaws.com",
            Some(BlockedHost::SsoOidc),
        ),
        ("oidc.us-east-1.api.aws", Some(BlockedHost::SsoOidc)),
        ("OIDC.us-east-1.amazonaws.com", Some(BlockedHost::SsoOidc)),
        (
            "oidc.cn-north-1.amazonaws.com.cn",
            Some(BlockedHost::SsoOidc),
        ),
        (
            "oidc.us-east-1.dualstack.amazonaws.com",
            Some(BlockedHost::SsoOidc),
        ),
        ("oidc.eks.amazonaws.com", Some(BlockedHost::SsoOidc)),
        (
            "oidc.eks.us-east-1.x.amazonaws.com",
            Some(BlockedHost::SsoOidc),
        ),
        ("oidc.eks.ap-northeast-1.amazonaws.com", None),
        (
            "oidc-fips.eks.us-east-1.amazonaws.com",
            Some(BlockedHost::SsoOidc),
        ),
        ("oidc.eks.cn-north-1.amazonaws.com.cn", None),
        (
            "portal.sso.ap-northeast-1.amazonaws.com",
            Some(BlockedHost::SsoPortal),
        ),
        ("portal.sso.us-east-1.api.aws", Some(BlockedHost::SsoPortal)),
        ("us-east-1.signin.aws.amazon.com", Some(BlockedHost::Signin)),
        ("signin.aws.amazon.com", Some(BlockedHost::Signin)),
        ("us-east-1.oauth.signin.aws", Some(BlockedHost::Signin)),
        ("sts.us-east-1.amazonaws.com", None),
        ("oidc.example.test", None),
        ("api.openai.com", None),
    ] {
        assert_eq!(blocked(host), expected, "{host}");
    }
}

#[test]
fn eks_cluster_api_endpoints_and_oidc_issuers_pass_through() {
    for host in [
        "A95FBC8B5E2C1D3F4A5B6C7D8E9F0A1B.gr7.ap-northeast-1.eks.amazonaws.com",
        "a95fbc8b5e2c1d3f4a5b6c7d8e9f0a1b.yl4.us-west-2.eks.amazonaws.com",
        "oidc.eks.ap-northeast-1.amazonaws.com",
        "OIDC.EKS.us-east-1.amazonaws.com",
    ] {
        assert!(is_passthrough_host(host), "{host}");
    }
    for host in [
        "eks.ap-northeast-1.amazonaws.com",
        "eks-fips.us-east-1.amazonaws.com",
        "oidc.ap-northeast-1.amazonaws.com",
        "oidc.eks.amazonaws.com",
        "oidc.eks.ap-northeast-1.api.aws",
        "x.oidc.eks.ap-northeast-1.amazonaws.com",
        "sts.ap-northeast-1.amazonaws.com",
        "gr7.ap-northeast-1.eks.amazonaws.com",
        "A95FBC8B5E2C1D3F4A5B6C7D8E9F0A1.gr7.ap-northeast-1.eks.amazonaws.com",
        "G95FBC8B5E2C1D3F4A5B6C7D8E9F0A1B.gr7.ap-northeast-1.eks.amazonaws.com",
        "A95FBC8B5E2C1D3F4A5B6C7D8E9F0A1B.ap-northeast-1.eks.amazonaws.com",
        "x.A95FBC8B5E2C1D3F4A5B6C7D8E9F0A1B.gr7.ap-northeast-1.eks.amazonaws.com",
        "A95FBC8B5E2C1D3F4A5B6C7D8E9F0A1B.gr7.ap-northeast-1.eks.amazonaws.com.evil.test",
    ] {
        assert!(!is_passthrough_host(host), "{host}");
    }
}

#[test]
fn validates_rule_specs() {
    let bad = |spec: AwsKeySpec| AwsRule::from_specs(&[spec]).unwrap_err();
    assert_eq!(
        bad(spec("bad name", DUMMY)),
        AwsRuleError::InvalidName("bad name".into())
    );
    assert_eq!(
        bad(spec("dev", "short")),
        AwsRuleError::InvalidDummy("dev".into())
    );
    assert_eq!(
        bad(AwsKeySpec {
            secret_access_key: "no/slash".into(),
            ..spec("dev", DUMMY)
        }),
        AwsRuleError::InvalidSecretName {
            rule: "dev".into(),
            secret: "no/slash".into()
        }
    );
    assert_eq!(
        bad(AwsKeySpec {
            services: Some(vec![]),
            ..spec("dev", DUMMY)
        }),
        AwsRuleError::InvalidFilter {
            rule: "dev".into(),
            field: "services"
        }
    );
    assert_eq!(
        AwsRule::from_specs(&[spec("a", DUMMY), spec("a", OTHER)]).unwrap_err(),
        AwsRuleError::DuplicateName("a".into())
    );
    assert_eq!(
        AwsRule::from_specs(&[spec("a", DUMMY), spec("b", &format!("{DUMMY}X"))]).unwrap_err(),
        AwsRuleError::OverlappingDummies("a".into(), "b".into())
    );
    let parsed: AwsKeySpec = toml::from_str(
        r#"
        name = "dev"
        dummy_access_key_id = "CREDSHIMDUMMYAWSKEYAAAAAAAA"
        access_key_id = "aws-akid"
        secret_access_key = "aws-secret"
        services = ["sts", "s3"]
        regions = ["ap-northeast-1"]
        "#,
    )
    .unwrap();
    assert_eq!(AwsRule::from_specs(&[parsed]).unwrap().len(), 1);
}

#[test]
fn resigns_a_bound_request_and_reports_its_labels() {
    let rules = rules();
    let parts = signed(
        "POST",
        "/",
        "sts",
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let host = "sts.ap-northeast-1.amazonaws.com";
    assert!(credshim_aws::policy::needs_body(&rules, host, &parts));
    let body = b"Action=GetCallerIdentity&Version=2011-06-15";
    let Decision::Resign(resign) = credshim_aws::policy::decide(&rules, host, &parts, Some(body))
    else {
        panic!("expected a re-sign");
    };
    assert_eq!(resign.rule.name(), "dev");
    assert_eq!(resign.payload, Payload::Buffered);
    assert_eq!(
        resign.labels.operation.as_deref(),
        Some("GetCallerIdentity")
    );
    assert_eq!(resign.labels.scope.unwrap().region, "ap-northeast-1");
}

#[test]
fn s3_payload_hash_decides_how_the_body_is_signed() {
    let rules = rules();
    let host = "bucket.s3.ap-northeast-1.amazonaws.com";
    for (value, expected) in [
        ("UNSIGNED-PAYLOAD", Ok(Payload::Unsigned)),
        (
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            Ok(Payload::StreamingUnsignedTrailer),
        ),
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            Ok(Payload::Precomputed(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            )),
        ),
        (
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
            Err(Reason::SignedChunks),
        ),
        (
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
            Err(Reason::SignedChunks),
        ),
        ("E3B0C442", Err(Reason::BadPayloadHash)),
    ] {
        let parts = signed("PUT", "/key", "s3", &[("x-amz-content-sha256", value)]);
        assert!(!credshim_aws::policy::needs_body(&rules, host, &parts));
        let got = match credshim_aws::policy::decide(&rules, host, &parts, None) {
            Decision::Resign(resign) => Ok(resign.payload),
            Decision::Deny(denial) => Err(denial.reason),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(got, expected, "{value}");
    }
    let parts = signed("PUT", "/key", "s3", &[]);
    assert_eq!(
        reason(credshim_aws::policy::decide(&rules, host, &parts, None)),
        Reason::BadPayloadHash
    );
}

#[test]
fn dummy_outside_aws_or_outside_the_authorization_credential_is_denied() {
    let rules = rules();
    let parts = signed("GET", "/", "sts", &[]);
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "api.openai.com",
            &parts,
            None
        )),
        Reason::NotBound
    );
    let parts = request(
        "GET",
        &format!("/?X-Amz-Credential={DUMMY}%2F20261001"),
        &[],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "sts.us-east-1.amazonaws.com",
            &parts,
            Some(b"")
        )),
        Reason::UnsupportedLocation
    );
    let parts = request(
        "GET",
        "/",
        &[
            ("authorization", "AWS4-HMAC-SHA256 Credential="),
            ("x-note", DUMMY),
        ],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "sts.us-east-1.amazonaws.com",
            &parts,
            Some(b"")
        )),
        Reason::BadAuthorization
    );
}

#[test]
fn service_and_region_filters_use_the_credential_scope() {
    let rules = AwsRule::from_specs(&[AwsKeySpec {
        services: Some(vec!["sts".into()]),
        regions: Some(vec!["ap-northeast-1".into()]),
        ..spec("dev", DUMMY)
    }])
    .unwrap();
    let host = "dynamodb.ap-northeast-1.amazonaws.com";
    let parts = signed("POST", "/", "dynamodb", &[]);
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            host,
            &parts,
            Some(b"{}")
        )),
        Reason::ServiceNotAllowed
    );
    let auth = authorization(DUMMY, "us-west-2", "sts");
    let parts = request(
        "POST",
        "/",
        &[("authorization", &auth), ("x-amz-date", "20261001T000000Z")],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "sts.us-west-2.amazonaws.com",
            &parts,
            Some(b"")
        )),
        Reason::RegionNotAllowed
    );
}

#[test]
fn credential_issuing_operations_are_denied_whichever_way_they_are_named() {
    let rules = rules();
    let sts = "sts.ap-northeast-1.amazonaws.com";
    let form = [("content-type", "application/x-www-form-urlencoded")];
    for (uri, body) in [
        ("/", &b"Action=AssumeRole&RoleArn=x"[..]),
        ("/", b"Action=GetSessionToken"),
        ("/?Action=GetCallerIdentity", b"Action=GetFederationToken"),
        ("/?Action=AssumeRoot", b""),
        ("/", b"action=getsessiontoken"),
    ] {
        let parts = signed("POST", uri, "sts", &form);
        assert_eq!(
            reason(credshim_aws::policy::decide(
                &rules,
                sts,
                &parts,
                Some(body)
            )),
            Reason::CredentialOperation,
            "{uri} {body:?}"
        );
    }
    let iam = signed("POST", "/", "iam", &form);
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "iam.amazonaws.com",
            &iam,
            Some(b"Action=CreateAccessKey&UserName=x")
        )),
        Reason::CredentialOperation
    );
    let ssm = signed(
        "POST",
        "/",
        "ssm",
        &[("x-amz-target", "AmazonSSM.GetAccessToken")],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "ssm.ap-northeast-1.amazonaws.com",
            &ssm,
            Some(b"{}")
        )),
        Reason::CredentialOperation
    );
    let eks = signed(
        "POST",
        "/clusters/dev/assume-role-for-pod-identity",
        "eks-auth",
        &[],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "eks-auth.ap-northeast-1.api.aws",
            &eks,
            Some(b"{}")
        )),
        Reason::NotBound
    );
    let eks_on_amazonaws = signed(
        "POST",
        "/clusters/dev/assume-role-for-pod-identity",
        "eks-auth",
        &[],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "eks-auth.ap-northeast-1.amazonaws.com",
            &eks_on_amazonaws,
            Some(b"{}")
        )),
        Reason::CredentialOperation
    );
    for uri in ["/?session", "/bucket?session="] {
        let s3 = signed(
            "GET",
            uri,
            "s3",
            &[("x-amz-content-sha256", "UNSIGNED-PAYLOAD")],
        );
        assert_eq!(
            reason(credshim_aws::policy::decide(
                &rules,
                "bucket.s3.ap-northeast-1.amazonaws.com",
                &s3,
                None
            )),
            Reason::CredentialOperation,
            "{uri}"
        );
    }
    let cbor = signed(
        "POST",
        "/service/GraniteServiceVersion20100801/operation/GetSpaceCredentialsForOrganization",
        "cloudwatch",
        &[],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "monitoring.ap-northeast-1.amazonaws.com",
            &cbor,
            Some(b"")
        )),
        Reason::CredentialOperation
    );
}

#[test]
fn ordinary_operations_with_similar_names_pass() {
    let rules = rules();
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let parts = signed("POST", "/", "sts", &form);
    assert!(matches!(
        credshim_aws::policy::decide(
            &rules,
            "sts.ap-northeast-1.amazonaws.com",
            &parts,
            Some(b"Action=GetCallerIdentity")
        ),
        Decision::Resign(_)
    ));
    let s3 = signed(
        "GET",
        "/?list-type=2",
        "s3",
        &[("x-amz-content-sha256", "UNSIGNED-PAYLOAD")],
    );
    assert!(matches!(
        credshim_aws::policy::decide(&rules, "bucket.s3.ap-northeast-1.amazonaws.com", &s3, None),
        Decision::Resign(_)
    ));
    let other_service = signed(
        "POST",
        "/",
        "bedrock",
        &[("x-amz-target", "Bedrock.CreateSession")],
    );
    assert!(matches!(
        credshim_aws::policy::decide(
            &rules,
            "bedrock.ap-northeast-1.amazonaws.com",
            &other_service,
            Some(b"{}")
        ),
        Decision::Resign(_)
    ));
}

#[test]
fn unsigned_credential_apis_are_denied_without_any_rule() {
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let sts = "sts.ap-northeast-1.amazonaws.com";
    let parts = request("POST", "/", &form);
    assert!(credshim_aws::policy::needs_body(&[], sts, &parts));
    for body in [
        &b"Action=AssumeRoleWithWebIdentity&WebIdentityToken=x"[..],
        b"Action=AssumeRoleWithSAML",
    ] {
        assert_eq!(
            reason(credshim_aws::policy::decide(&[], sts, &parts, Some(body))),
            Reason::UnsignedCredentialOperation
        );
    }
    let cognito = request(
        "POST",
        "/",
        &[(
            "x-amz-target",
            "AWSCognitoIdentityService.GetCredentialsForIdentity",
        )],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &[],
            "cognito-identity.ap-northeast-1.amazonaws.com",
            &cognito,
            Some(b"{}")
        )),
        Reason::UnsignedCredentialOperation
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &[],
            "oidc.ap-northeast-1.amazonaws.com",
            &request("POST", "/token", &[]),
            None
        )),
        Reason::BlockedHost(BlockedHost::SsoOidc)
    );
    let plain = request("POST", "/", &form);
    assert!(matches!(
        credshim_aws::policy::decide(&[], sts, &plain, Some(b"Action=GetCallerIdentity")),
        Decision::Pass(_)
    ));
    assert!(!credshim_aws::policy::needs_body(
        &[],
        "dynamodb.ap-northeast-1.amazonaws.com",
        &plain
    ));
}

#[test]
fn unsigned_credential_apis_are_denied_on_fips_endpoints() {
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let sts = "sts-fips.us-east-1.amazonaws.com";
    let get = request(
        "GET",
        "/?Action=AssumeRoleWithWebIdentity&WebIdentityToken=x",
        &[],
    );
    assert!(credshim_aws::policy::needs_body(&[], sts, &get));
    assert_eq!(
        reason(credshim_aws::policy::decide(&[], sts, &get, Some(b""))),
        Reason::UnsignedCredentialOperation
    );
    let post = request("POST", "/", &form);
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &[],
            sts,
            &post,
            Some(b"Action=AssumeRoleWithSAML")
        )),
        Reason::UnsignedCredentialOperation
    );
    let cognito = request(
        "POST",
        "/",
        &[(
            "x-amz-target",
            "AWSCognitoIdentityService.GetCredentialsForIdentity",
        )],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &[],
            "cognito-identity-fips.us-east-1.amazonaws.com",
            &cognito,
            Some(b"{}")
        )),
        Reason::UnsignedCredentialOperation
    );
}

#[test]
fn dot_segments_and_case_do_not_hide_rest_credential_operations() {
    let rules = rules();
    let host = "deadline.ap-northeast-1.amazonaws.com";
    for path in [
        "/2023-10-12/farms/f/fleets/g/./read-roles",
        "/2023-10-12/farms/f/fleets/g/x/../read-roles",
        "/2023-10-12/farms/f/fleets/g/%2E/READ-ROLES",
    ] {
        let parts = signed("GET", path, "deadline", &[]);
        assert_eq!(
            reason(credshim_aws::policy::decide(
                &rules,
                host,
                &parts,
                Some(b"")
            )),
            Reason::CredentialOperation,
            "{path}"
        );
    }
}

#[test]
fn comma_joined_targets_and_encoded_bodies_do_not_hide_operations() {
    let rules = rules();
    let parts = signed(
        "POST",
        "/",
        "sts",
        &[(
            "x-amz-target",
            "AWSSecurityTokenServiceV20110615.AssumeRole, X.GetCallerIdentity",
        )],
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "sts.ap-northeast-1.amazonaws.com",
            &parts,
            Some(b"{}")
        )),
        Reason::CredentialOperation
    );
    let gzip = signed("POST", "/", "sts", &[("content-encoding", "gzip")]);
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            "sts.ap-northeast-1.amazonaws.com",
            &gzip,
            Some(b"\x1f\x8b")
        )),
        Reason::EncodedBody
    );
}

#[test]
fn the_host_must_be_an_endpoint_of_the_scope_service_and_region() {
    let rules = rules();
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let resigned = |host: &str, service: &str, region: &str| {
        let auth = authorization(DUMMY, region, service);
        let mut headers = vec![
            ("authorization", auth.as_str()),
            ("x-amz-date", "20261001T010203Z"),
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
        ];
        headers.extend_from_slice(&form);
        let parts = request("POST", "/", &headers);
        match credshim_aws::policy::decide(&rules, host, &parts, Some(b"Action=GetCallerIdentity"))
        {
            Decision::Resign(_) => Ok(()),
            Decision::Deny(denial) => Err(denial.reason),
            other => panic!("unexpected {other:?}"),
        }
    };
    for (host, service, region) in [
        ("sts.ap-northeast-1.amazonaws.com", "sts", "ap-northeast-1"),
        ("sts-fips.us-east-1.amazonaws.com", "sts", "us-east-1"),
        ("iam.amazonaws.com", "iam", "us-east-1"),
        (
            "bucket.s3.ap-northeast-1.amazonaws.com",
            "s3",
            "ap-northeast-1",
        ),
        ("s3.amazonaws.com", "s3", "us-east-1"),
        ("bucket.s3-us-west-2.amazonaws.com", "s3", "us-west-2"),
        (
            "123456789012.s3-control.us-east-1.amazonaws.com",
            "s3",
            "us-east-1",
        ),
        (
            "bedrock-runtime.us-east-1.amazonaws.com",
            "bedrock",
            "us-east-1",
        ),
        (
            "monitoring.us-east-1.amazonaws.com",
            "monitoring",
            "us-east-1",
        ),
        ("email.us-east-1.amazonaws.com", "ses", "us-east-1"),
    ] {
        assert_eq!(resigned(host, service, region), Ok(()), "{host}");
    }
    for (host, service, region) in [
        (
            "sts.ap-northeast-1.amazonaws.com",
            "dynamodb",
            "ap-northeast-1",
        ),
        ("sts.ap-northeast-1.amazonaws.com", "sts", "us-east-1"),
        (
            "abc123.execute-api.us-east-1.amazonaws.com",
            "s3",
            "us-east-1",
        ),
        ("sts.s3.us-east-1.amazonaws.com", "sts", "us-east-1"),
        ("ec2-1-2-3-4.compute-1.amazonaws.com", "ec2", "us-east-1"),
    ] {
        assert_eq!(
            resigned(host, service, region),
            Err(Reason::EndpointMismatch),
            "{host}"
        );
    }
    assert_eq!(
        resigned(
            "abc123.execute-api.us-east-1.amazonaws.com",
            "execute-api",
            "us-east-1"
        ),
        Err(Reason::ServiceNotAllowed)
    );
    let listed = AwsRule::from_specs(&[AwsKeySpec {
        services: Some(vec!["execute-api".into()]),
        ..spec("dev", DUMMY)
    }])
    .unwrap();
    let auth = authorization(DUMMY, "us-east-1", "execute-api");
    let parts = request(
        "GET",
        "/prod/items",
        &[("authorization", &auth), ("x-amz-date", "20261001T010203Z")],
    );
    assert!(matches!(
        credshim_aws::policy::decide(
            &listed,
            "abc123.execute-api.us-east-1.amazonaws.com",
            &parts,
            Some(b"")
        ),
        Decision::Resign(_)
    ));
}

fn identified(
    method: &str,
    host: &str,
    uri: &str,
    service: &str,
    extra: &[(&str, &str)],
) -> Vec<String> {
    let parts = signed(method, uri, service, extra);
    let scope = SigV4Auth::from_headers(&parts.headers)
        .unwrap()
        .unwrap()
        .scope;
    let names = credshim_aws::operation::names(&parts, None);
    credshim_aws::operation::identify(&scope, host, &parts, &names)
}

type RouteCase<'a> = (
    &'a str,
    &'a str,
    &'a str,
    &'a [(&'a str, &'a str)],
    &'a [&'a str],
);

#[test]
fn rest_operations_are_identified_by_their_most_specific_route() {
    let virtual_host = "bucket.s3.ap-northeast-1.amazonaws.com";
    let path_style = "s3.ap-northeast-1.amazonaws.com";
    let cases: &[RouteCase<'_>] = &[
        ("GET", virtual_host, "/a/b.txt", &[], &["GetObject"]),
        ("GET", path_style, "/bucket/a/b.txt", &[], &["GetObject"]),
        (
            "GET",
            virtual_host,
            "/?list-type=2&prefix=",
            &[],
            &["ListObjectsV2"],
        ),
        ("GET", virtual_host, "/", &[], &["ListObjects"]),
        ("GET", path_style, "/bucket", &[], &["ListObjects"]),
        (
            "GET",
            virtual_host,
            "/a.txt?uploadId=1",
            &[],
            &["ListParts"],
        ),
        ("GET", virtual_host, "/a.txt?acl", &[], &["GetObjectAcl"]),
        ("GET", virtual_host, "/?acl", &[], &["GetBucketAcl"]),
        ("PUT", virtual_host, "/a.txt", &[], &["PutObject"]),
        (
            "PUT",
            virtual_host,
            "/a.txt?partNumber=1&uploadId=1",
            &[],
            &["UploadPart"],
        ),
        (
            "PUT",
            virtual_host,
            "/a.txt",
            &[("x-amz-copy-source", "other/b.txt")],
            &["CopyObject"],
        ),
        (
            "GET",
            virtual_host,
            "/?lifecycle",
            &[],
            &["GetBucketLifecycle", "GetBucketLifecycleConfiguration"],
        ),
        ("GET", virtual_host, "/a/../b.txt", &[], &[]),
    ];
    for (method, host, uri, headers, expected) in cases {
        assert_eq!(
            identified(method, host, uri, "s3", headers),
            *expected,
            "{method} {host}{uri}"
        );
    }
    assert_eq!(
        identified(
            "GET",
            "lambda.ap-northeast-1.amazonaws.com",
            "/2015-03-31/functions/",
            "lambda",
            &[]
        ),
        ["ListFunctions"]
    );
    assert_eq!(
        identified(
            "GET",
            "lambda.ap-northeast-1.amazonaws.com",
            "/2015-03-31/functions/fn/configuration",
            "lambda",
            &[]
        ),
        ["GetFunctionConfiguration"]
    );
    assert!(
        identified(
            "GET",
            "lambda.ap-northeast-1.amazonaws.com",
            "/not-an-operation",
            "lambda",
            &[]
        )
        .is_empty()
    );
    assert_eq!(
        identified(
            "POST",
            "sts.ap-northeast-1.amazonaws.com",
            "/?Action=GetCallerIdentity",
            "sts",
            &[]
        ),
        ["GetCallerIdentity"]
    );
}

#[test]
fn the_session_manager_data_channel_is_resigned_as_open_data_channel() {
    let host = "ssmmessages.ap-northeast-1.amazonaws.com";
    let uri = "/v1/data-channel/user@example.com-0123456789abcdef?role=publish_subscribe&cell-number=AAEAAQ";
    assert_eq!(
        identified("GET", host, uri, "ssmmessages", &[]),
        ["OpenDataChannel"]
    );
    let parts = signed("GET", uri, "ssmmessages", &[]);
    let any_operation = rules();
    let Decision::Resign(resign) =
        credshim_aws::policy::decide(&any_operation, host, &parts, Some(b""))
    else {
        panic!("the data channel was not re-signed");
    };
    assert_eq!(resign.labels.operation.as_deref(), Some("OpenDataChannel"));
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &any_operation,
            "ssm.ap-northeast-1.amazonaws.com",
            &parts,
            Some(b"")
        )),
        Reason::EndpointMismatch
    );
    let listed = with_operations(&["ssm:StartSession", "ssmmessages:OpenDataChannel"]);
    assert!(matches!(
        credshim_aws::policy::decide(&listed, host, &parts, Some(b"")),
        Decision::Resign(_)
    ));
    let unlisted = with_operations(&["ssm:StartSession"]);
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &unlisted,
            host,
            &parts,
            Some(b"")
        )),
        Reason::OperationNotAllowed
    );
}

fn with_operations(operations: &[&str]) -> Vec<AwsRule> {
    let mut rule = spec("dev", DUMMY);
    rule.operations = Some(operations.iter().map(|op| op.to_string()).collect());
    AwsRule::from_specs(&[rule]).unwrap()
}

#[test]
fn every_identified_operation_must_be_on_the_allow_list() {
    let rules = with_operations(&["sts:GetCallerIdentity", "s3:Get*", "s3:ListObjects*"]);
    let s3 = "bucket.s3.ap-northeast-1.amazonaws.com";
    let decide = |method: &str, host: &str, uri: &str, service: &str| {
        let parts = signed(
            method,
            uri,
            service,
            &[("x-amz-content-sha256", "UNSIGNED-PAYLOAD")],
        );
        credshim_aws::policy::decide(&rules, host, &parts, Some(b""))
    };
    assert!(matches!(
        decide("GET", s3, "/a.txt", "s3"),
        Decision::Resign(_)
    ));
    assert!(matches!(
        decide("GET", s3, "/a.txt?acl", "s3"),
        Decision::Resign(_)
    ));
    assert!(matches!(
        decide("GET", s3, "/?list-type=2", "s3"),
        Decision::Resign(_)
    ));
    assert_eq!(
        reason(decide("PUT", s3, "/a.txt", "s3")),
        Reason::OperationNotAllowed
    );
    assert_eq!(
        reason(decide("DELETE", s3, "/a.txt", "s3")),
        Reason::OperationNotAllowed
    );
    let sts = "sts.ap-northeast-1.amazonaws.com";
    assert!(matches!(
        decide("POST", sts, "/?Action=getcalleridentity", "sts"),
        Decision::Resign(_)
    ));
    assert_eq!(
        reason(decide(
            "POST",
            sts,
            "/?Action=GetCallerIdentity&Action=GetAccessKeyInfo",
            "sts"
        )),
        Reason::OperationNotAllowed
    );
    assert_eq!(
        reason(decide("POST", sts, "/", "sts")),
        Reason::OperationNotAllowed
    );
    let other_service = with_operations(&["s3:GetCallerIdentity"]);
    let parts = signed("POST", "/?Action=GetCallerIdentity", "sts", &[]);
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &other_service,
            sts,
            &parts,
            Some(b"")
        )),
        Reason::OperationNotAllowed
    );
}

#[test]
fn operation_patterns_and_limits_are_validated() {
    for bad in [
        "GetObject",
        "S3:GetObject",
        "s3:",
        "s3:Get*Object",
        "s3:Get-Object",
        ":GetObject",
    ] {
        let mut rule = spec("dev", DUMMY);
        rule.operations = Some(vec![bad.to_string()]);
        assert!(
            matches!(
                AwsRule::from_specs(&[rule]),
                Err(AwsRuleError::InvalidOperation { .. })
            ),
            "{bad}"
        );
    }
    let mut rule = spec("dev", DUMMY);
    rule.operations = Some(Vec::new());
    assert_eq!(
        AwsRule::from_specs(&[rule]).unwrap_err(),
        AwsRuleError::NoOperations("dev".into())
    );
    for wildcard in ["s3:*", "ec2:Describe*"] {
        let mut rule = spec("dev", DUMMY);
        rule.operations = Some(vec![wildcard.to_string()]);
        assert!(AwsRule::from_specs(&[rule]).is_ok(), "{wildcard}");
    }
    let mut rule = spec("dev", DUMMY);
    rule.limits.per_day = Some(0);
    assert_eq!(
        AwsRule::from_specs(&[rule]).unwrap_err(),
        AwsRuleError::ZeroLimit("dev".into())
    );
}

#[test]
fn greedy_routes_dot_segments_bucket_labels_and_spoofed_names_never_hide_an_operation() {
    let web = "workspaces-web.ap-northeast-1.amazonaws.com";
    let arn = "/portals/arn%3Aaws%3Aworkspaces-web%3Aap-northeast-1%3A123456789012%3Aportal%2Fabc";
    assert_eq!(
        identified("DELETE", web, arn, "workspaces-web", &[]),
        ["DeletePortal"]
    );
    assert_eq!(
        identified(
            "PUT",
            web,
            &format!("{arn}?browserSettingsArn=x"),
            "workspaces-web",
            &[]
        ),
        ["UpdatePortal"]
    );
    let slash_arn =
        "/portals/arn:aws:workspaces-web:ap-northeast-1:123456789012:portal/abc/browserSettings";
    let both = identified("DELETE", web, slash_arn, "workspaces-web", &[]);
    assert!(both.contains(&"DeletePortal".to_string()), "{both:?}");
    assert!(
        both.contains(&"DisassociateBrowserSettings".to_string()),
        "{both:?}"
    );

    let s3 = "bucket.s3.ap-northeast-1.amazonaws.com";
    assert_eq!(
        identified("DELETE", s3, "/?analytics&id=1&policy", "s3", &[]).len(),
        2
    );
    assert_eq!(
        identified(
            "GET",
            "s3.foo.s3.ap-northeast-1.amazonaws.com",
            "/key",
            "s3",
            &[]
        ),
        ["GetObject"]
    );
    for path in [
        "/bucket/x/..",
        "/bucket/./x",
        "/bucket//x",
        "/bucket/x/%2e%2e",
    ] {
        assert!(
            identified("PUT", "s3.ap-northeast-1.amazonaws.com", path, "s3", &[]).is_empty(),
            "{path}"
        );
    }
    assert!(
        identified(
            "GET",
            "lambda.ap-northeast-1.amazonaws.com",
            "/not-an-operation?Action=ListFunctions",
            "lambda",
            &[]
        )
        .is_empty()
    );
    for method in ["GET", "PUT", "DELETE"] {
        assert!(
            identified(method, s3, "//", "s3", &[]).is_empty(),
            "{method} //"
        );
    }
    assert_eq!(identified("GET", s3, "/dir/", "s3", &[]), ["GetObject"]);
    assert_eq!(
        identified(
            "GET",
            "s3.ap-northeast-1.amazonaws.com",
            "/bucket/",
            "s3",
            &[]
        ),
        ["ListObjects"]
    );
}

const OWNER_ARN: &str = "arn:aws:iam::123456789012:role/stg-EKSOwnerRole";
const OWNER_DUMMY: &str = "CREDSHIMDUMMYAWSKEYOWNERRL";

fn assume_spec(name: &str, dummy: &str, source: &str, role_arn: &str) -> AwsAssumeRoleSpec {
    AwsAssumeRoleSpec {
        name: name.to_string(),
        dummy_access_key_id: dummy.to_string(),
        source: source.to_string(),
        role_arn: role_arn.to_string(),
        role_session_name: None,
        duration_seconds: None,
        services: None,
        regions: None,
        operations: None,
        eks_clusters: None,
        limits: Default::default(),
    }
}

fn assume_rules(source: AwsKeySpec) -> Vec<AwsRule> {
    AwsRule::from_sections(
        &[source],
        &[],
        &[assume_spec("owner", OWNER_DUMMY, "dev", OWNER_ARN)],
        &[],
    )
    .unwrap()
}

fn assume_form(extra: &str) -> Vec<u8> {
    format!(
        "Action=AssumeRole&Version=2011-06-15&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fstg-EKSOwnerRole&RoleSessionName=aws-go-sdk-1&DurationSeconds=900{extra}"
    )
    .into_bytes()
}

#[test]
fn assume_role_of_a_configured_role_from_its_source_is_answered() {
    let rules = assume_rules(spec("dev", DUMMY));
    let sts = "sts.ap-northeast-1.amazonaws.com";
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let parts = signed("POST", "/", "sts", &form);
    let Decision::Assume(answer) =
        credshim_aws::policy::decide(&rules, sts, &parts, Some(assume_form("").as_slice()))
    else {
        panic!("AssumeRole was not answered");
    };
    assert_eq!(answer.source.name(), "dev");
    assert_eq!(answer.rule.name(), "owner");
    assert_eq!(answer.labels.operation.as_deref(), Some("AssumeRole"));
    let role = answer.rule.assumed_role().unwrap();
    assert_eq!(role.session_name, "credshim-owner");
    assert_eq!(role.duration, std::time::Duration::from_secs(3600));
    assert_eq!(role.sts_host(), "sts.us-east-1.amazonaws.com");
}

#[test]
fn assume_role_outside_the_configuration_stays_a_credential_operation() {
    let rules = assume_rules(spec("dev", DUMMY));
    let sts = "sts.ap-northeast-1.amazonaws.com";
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let parts = signed("POST", "/", "sts", &form);
    for body in [
        &b"Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2FOther&RoleSessionName=s"[..],
        b"Action=AssumeRole&RoleSessionName=s",
        assume_form("&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fstg-EKSOwnerRole").as_slice(),
        b"Action=GetSessionToken&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fstg-EKSOwnerRole",
    ] {
        assert_eq!(
            reason(credshim_aws::policy::decide(&rules, sts, &parts, Some(body))),
            Reason::CredentialOperation,
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    let mut chained = request(
        "POST",
        "/",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-amz-date", "20261001T010203Z"),
        ],
    );
    chained.headers.insert(
        "authorization",
        authorization(OWNER_DUMMY, "ap-northeast-1", "sts")
            .parse()
            .unwrap(),
    );
    assert_eq!(
        reason(credshim_aws::policy::decide(
            &rules,
            sts,
            &chained,
            Some(assume_form("").as_slice())
        )),
        Reason::CredentialOperation
    );
}

#[test]
fn assume_role_parameters_that_change_the_session_are_refused() {
    let rules = assume_rules(spec("dev", DUMMY));
    let sts = "sts.ap-northeast-1.amazonaws.com";
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let parts = signed("POST", "/", "sts", &form);
    for extra in [
        "&Policy=%7B%7D",
        "&PolicyArns.member.1.arn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2FReadOnlyAccess",
        "&Tags.member.1.Key=k&Tags.member.1.Value=v",
        "&ExternalId=x",
        "&SourceIdentity=me",
    ] {
        assert_eq!(
            reason(credshim_aws::policy::decide(
                &rules,
                sts,
                &parts,
                Some(assume_form(extra).as_slice())
            )),
            Reason::AssumeRoleParameters,
            "{extra}"
        );
    }
}

#[test]
fn assume_role_follows_the_scope_of_the_source_rule() {
    let sts = "sts.ap-northeast-1.amazonaws.com";
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let parts = signed("POST", "/", "sts", &form);
    let decide = |source: AwsKeySpec| {
        let rules = assume_rules(source);
        match credshim_aws::policy::decide(&rules, sts, &parts, Some(assume_form("").as_slice())) {
            Decision::Assume(_) => Ok(()),
            Decision::Deny(denial) => Err(denial.reason),
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!(
        decide(AwsKeySpec {
            operations: Some(vec!["s3:GetObject".into()]),
            ..spec("dev", DUMMY)
        }),
        Err(Reason::OperationNotAllowed)
    );
    assert_eq!(
        decide(AwsKeySpec {
            operations: Some(vec!["sts:AssumeRole".into()]),
            ..spec("dev", DUMMY)
        }),
        Ok(())
    );
    assert_eq!(
        decide(AwsKeySpec {
            services: Some(vec!["s3".into()]),
            ..spec("dev", DUMMY)
        }),
        Err(Reason::ServiceNotAllowed)
    );
    assert_eq!(
        decide(AwsKeySpec {
            regions: Some(vec!["us-west-2".into()]),
            ..spec("dev", DUMMY)
        }),
        Err(Reason::RegionNotAllowed)
    );
}

#[test]
fn aws_assume_role_sections_are_validated() {
    let build = |assumed: AwsAssumeRoleSpec| {
        AwsRule::from_sections(&[spec("dev", DUMMY)], &[], &[assumed], &[])
    };
    let valid = || assume_spec("owner", OWNER_DUMMY, "dev", OWNER_ARN);
    assert!(build(valid()).is_ok());
    assert_eq!(
        build(AwsAssumeRoleSpec {
            source: "missing".into(),
            ..valid()
        })
        .unwrap_err(),
        AwsRuleError::UnknownSource {
            rule: "owner".into(),
            from: "missing".into()
        }
    );
    for arn in [
        "arn:aws:iam::12345678901:role/x",
        "arn:aws:sts::123456789012:assumed-role/x/y",
        "arn:aws:iam::123456789012:user/x",
        "arn:aws:iam::123456789012:role/",
        "arn:other:iam::123456789012:role/x",
        "arn:aws:iam::123456789012:role/bad name",
    ] {
        assert_eq!(
            build(AwsAssumeRoleSpec {
                role_arn: arn.into(),
                ..valid()
            })
            .unwrap_err(),
            AwsRuleError::InvalidRoleArn("owner".into()),
            "{arn}"
        );
    }
    for arn in [
        "arn:aws:iam::123456789012:role/path/to/Name",
        "arn:aws-cn:iam::123456789012:role/x",
        "arn:aws-us-gov:iam::123456789012:role/x",
    ] {
        assert!(
            build(AwsAssumeRoleSpec {
                role_arn: arn.into(),
                ..valid()
            })
            .is_ok(),
            "{arn}"
        );
    }
    assert_eq!(
        build(AwsAssumeRoleSpec {
            role_session_name: Some("x".into()),
            ..valid()
        })
        .unwrap_err(),
        AwsRuleError::InvalidSessionName("owner".into())
    );
    for seconds in [899, 43201] {
        assert_eq!(
            build(AwsAssumeRoleSpec {
                duration_seconds: Some(seconds),
                ..valid()
            })
            .unwrap_err(),
            AwsRuleError::InvalidDuration("owner".into())
        );
    }
    assert_eq!(
        AwsRule::from_sections(
            &[spec("dev", DUMMY)],
            &[],
            &[valid(), assume_spec("owner-again", OTHER, "dev", OWNER_ARN)],
            &[],
        )
        .unwrap_err(),
        AwsRuleError::DuplicateAssumedRole("owner".into(), "owner-again".into())
    );
    assert_eq!(
        AwsRule::from_sections(
            &[spec("dev", DUMMY)],
            &[],
            &[
                valid(),
                assume_spec(
                    "chained",
                    OTHER,
                    "owner",
                    "arn:aws:iam::123456789012:role/x"
                )
            ],
            &[],
        )
        .unwrap_err(),
        AwsRuleError::UnknownSource {
            rule: "chained".into(),
            from: "owner".into()
        }
    );
    let china = AwsRule::from_sections(
        &[spec("dev", DUMMY)],
        &[],
        &[AwsAssumeRoleSpec {
            role_arn: "arn:aws-cn:iam::123456789012:role/x".into(),
            role_session_name: Some("ci@example.com".into()),
            duration_seconds: Some(900),
            ..valid()
        }],
        &[],
    )
    .unwrap();
    let role = china[1].assumed_role().unwrap();
    assert_eq!(role.sts_host(), "sts.cn-north-1.amazonaws.com.cn");
    assert_eq!(role.session_name, "ci@example.com");
}
