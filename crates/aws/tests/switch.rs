use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use credshim_aws::{
    Aws, AwsAssumeRoleSpec, AwsKeySpec, AwsRule, AwsRuleError, Decision, Reason, Signer,
};
use credshim_core::switch::{State, Switches};
use http::Request;
use http::request::Parts;

const DUMMY: &str = "CREDSHIMDUMMYAWSKEYAAAAAAAA";
const OTHER: &str = "CREDSHIMDUMMYAWSKEYBBBBBBBB";
const STS: &str = "sts.ap-northeast-1.amazonaws.com";
const BODY: &[u8] = b"Action=GetCallerIdentity&Version=2011-06-15";

fn spec(name: &str, dummy: Option<&str>) -> AwsKeySpec {
    AwsKeySpec {
        name: name.to_string(),
        dummy_access_key_id: dummy.map(str::to_string),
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

fn admin() -> AwsKeySpec {
    AwsKeySpec {
        takes_over: Some("prod".into()),
        off_by_default: true,
        operations: Some(vec!["sts:GetCallerIdentity".into()]),
        ..spec("prod-admin", None)
    }
}

fn signed() -> Parts {
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={DUMMY}/20261001/ap-northeast-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature={}",
        "0".repeat(64)
    );
    Request::post("/")
        .header("authorization", auth)
        .header("x-amz-date", "20261001T010203Z")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(())
        .unwrap()
        .into_parts()
        .0
}

fn aws(switches: &Arc<Switches>) -> Aws {
    let rules = AwsRule::from_specs(&[spec("prod", Some(DUMMY)), admin()]).unwrap();
    switches.declare(BTreeMap::from([
        ("prod".to_string(), State::On),
        ("prod-admin".to_string(), State::Off),
    ]));
    Aws::new(rules, Signer::default()).with_switches(switches.clone())
}

fn signing_rule(aws: &Aws) -> Result<String, Reason> {
    match aws.decide(STS, &signed(), Some(BODY)) {
        Decision::Resign(plan) => Ok(plan.rule.name().to_string()),
        Decision::Deny(denial) => Err(denial.reason),
        Decision::Pass(_) => panic!("the dummy was not recognized"),
        Decision::Assume(_) => panic!("GetCallerIdentity was answered as an AssumeRole"),
    }
}

#[test]
fn the_rule_that_takes_over_signs_only_while_it_is_on() {
    let switches = Arc::new(Switches::default());
    let aws = aws(&switches);
    let now = std::time::SystemTime::now();

    assert_eq!(signing_rule(&aws).as_deref(), Ok("prod"));
    switches
        .set(
            "prod-admin",
            State::On,
            Some(Duration::from_secs(60)),
            None,
            now,
        )
        .unwrap();
    assert_eq!(signing_rule(&aws).as_deref(), Ok("prod-admin"));
    switches.lower("prod-admin", None, None, now).unwrap();
    assert_eq!(signing_rule(&aws).as_deref(), Ok("prod"));
}

#[test]
fn a_base_rule_that_is_off_refuses_its_dummy_even_while_taken_over() {
    let switches = Arc::new(Switches::default());
    let aws = aws(&switches);
    let now = std::time::SystemTime::now();
    switches
        .set(
            "prod-admin",
            State::On,
            Some(Duration::from_secs(60)),
            None,
            now,
        )
        .unwrap();
    switches
        .lower("prod", Some(Duration::from_secs(60)), None, now)
        .unwrap();

    assert_eq!(signing_rule(&aws), Err(Reason::SwitchedOff));
    assert_eq!(Reason::SwitchedOff.name(), "off");
}

#[test]
fn eks_tokens_and_dummy_lookups_use_the_base_rule() {
    let switches = Arc::new(Switches::default());
    let aws = aws(&switches);
    switches
        .set(
            "prod-admin",
            State::On,
            Some(Duration::from_secs(60)),
            None,
            std::time::SystemTime::now(),
        )
        .unwrap();

    assert_eq!(aws.rule_with_dummy(DUMMY).map(AwsRule::name), Some("prod"));
    assert_eq!(aws.first_dummy_in(&signed()), Some("prod"));
}

#[test]
fn a_rule_off_by_default_refuses_its_own_dummy() {
    let switches = Arc::new(Switches::default());
    let rules = AwsRule::from_specs(&[AwsKeySpec {
        off_by_default: true,
        ..spec("prod", Some(DUMMY))
    }])
    .unwrap();
    let aws = Aws::new(rules, Signer::default()).with_switches(switches);

    assert_eq!(signing_rule(&aws), Err(Reason::SwitchedOff));
}

#[test]
fn takeovers_are_checked_when_the_config_loads() {
    let load = |specs: &[AwsKeySpec]| AwsRule::from_specs(specs).map(drop);

    assert_eq!(
        load(&[spec("prod", Some(DUMMY)), spec("prod-admin", None)]),
        Err(AwsRuleError::DummyOrTakeover("prod-admin".into()))
    );
    assert_eq!(
        load(&[
            spec("prod", Some(DUMMY)),
            AwsKeySpec {
                dummy_access_key_id: Some(OTHER.into()),
                ..admin()
            }
        ]),
        Err(AwsRuleError::DummyOrTakeover("prod-admin".into()))
    );
    assert_eq!(
        load(&[
            spec("prod", Some(DUMMY)),
            AwsKeySpec {
                off_by_default: false,
                ..admin()
            }
        ]),
        Err(AwsRuleError::TakeoverNotOffByDefault("prod-admin".into()))
    );
    assert_eq!(
        load(&[spec("staging", Some(DUMMY)), admin()]),
        Err(AwsRuleError::UnknownTakeover {
            rule: "prod-admin".into(),
            target: "prod".into()
        })
    );
    assert_eq!(
        load(&[
            spec("prod", Some(DUMMY)),
            admin(),
            AwsKeySpec {
                takes_over: Some("prod-admin".into()),
                ..admin()
            }
            .renamed("chained")
        ]),
        Err(AwsRuleError::UnknownTakeover {
            rule: "chained".into(),
            target: "prod-admin".into()
        })
    );
    assert_eq!(
        load(&[
            spec("prod", Some(DUMMY)),
            admin(),
            admin().renamed("second")
        ]),
        Err(AwsRuleError::TakenOverTwice {
            target: "prod".into(),
            first: "prod-admin".into(),
            second: "second".into()
        })
    );
    assert_eq!(
        load(&[
            spec("prod", Some(DUMMY)),
            admin(),
            spec("other", Some(OTHER))
        ]),
        Ok(())
    );
}

trait Renamed {
    fn renamed(self, name: &str) -> Self;
}

impl Renamed for AwsKeySpec {
    fn renamed(self, name: &str) -> Self {
        AwsKeySpec {
            name: name.to_string(),
            ..self
        }
    }
}

#[test]
fn an_assumed_role_is_off_while_its_source_is_off() {
    let rules =
        AwsRule::from_sections(&[spec("prod", Some(DUMMY))], &[], &[owner("prod")], &[]).unwrap();
    let switches = Arc::new(Switches::default());
    switches.declare(BTreeMap::from([
        ("prod".to_string(), State::On),
        ("owner".to_string(), State::On),
    ]));
    let aws = Aws::new(rules, Signer::default()).with_switches(switches.clone());
    let assumed = aws.rule_with_dummy(OTHER).unwrap();
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={OTHER}/20261001/ap-northeast-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature={}",
        "0".repeat(64)
    );
    let parts = Request::post("/")
        .header("authorization", auth)
        .header("x-amz-date", "20261001T010203Z")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(())
        .unwrap()
        .into_parts()
        .0;

    assert!(aws.is_on(assumed));
    switches
        .lower(
            "prod",
            Some(Duration::from_secs(60)),
            None,
            std::time::SystemTime::now(),
        )
        .unwrap();

    assert!(!aws.is_on(assumed));
    assert_eq!(
        aws.off_switch(assumed).map(|switch| switch.name.as_str()),
        Some("prod")
    );
    match aws.decide(STS, &parts, Some(BODY)) {
        Decision::Deny(denial) => {
            assert_eq!(denial.reason, Reason::SwitchedOff);
            assert_eq!(denial.rule.map(AwsRule::name), Some("owner"));
        }
        other => panic!("the assumed role was not refused: {other:?}"),
    }
}

fn owner(source: &str) -> AwsAssumeRoleSpec {
    AwsAssumeRoleSpec {
        name: "owner".into(),
        dummy_access_key_id: OTHER.into(),
        source: source.into(),
        role_arn: OWNER_ARN.into(),
        role_session_name: None,
        duration_seconds: None,
        services: None,
        regions: None,
        operations: None,
        eks_clusters: None,
        limits: Default::default(),
    }
}

const OWNER_ARN: &str = "arn:aws:iam::123456789012:role/Owner";

#[test]
fn assume_role_is_answered_for_the_source_while_a_rule_takes_it_over() {
    let rules = AwsRule::from_sections(
        &[spec("prod", Some(DUMMY)), admin()],
        &[],
        &[owner("prod")],
        &[],
    )
    .unwrap();
    let switches = Arc::new(Switches::default());
    switches.declare(BTreeMap::from([
        ("prod".to_string(), State::On),
        ("prod-admin".to_string(), State::Off),
        ("owner".to_string(), State::On),
    ]));
    let aws = Aws::new(rules, Signer::default()).with_switches(switches.clone());
    switches
        .set(
            "prod-admin",
            State::On,
            Some(Duration::from_secs(60)),
            None,
            std::time::SystemTime::now(),
        )
        .unwrap();
    let body = format!(
        "Action=AssumeRole&Version=2011-06-15&RoleArn={}&RoleSessionName=terraform",
        form_urlencoded::byte_serialize(OWNER_ARN.as_bytes()).collect::<String>()
    );

    match aws.decide(STS, &signed(), Some(body.as_bytes())) {
        Decision::Assume(answer) => {
            assert_eq!(answer.source.name(), "prod");
            assert_eq!(answer.rule.name(), "owner");
        }
        other => panic!("the AssumeRole was not answered: {other:?}"),
    }
}

#[test]
fn an_assumed_role_cannot_take_a_rule_that_takes_over_as_its_source() {
    let err = AwsRule::from_sections(
        &[spec("prod", Some(DUMMY)), admin()],
        &[],
        &[owner("prod-admin")],
        &[],
    )
    .unwrap_err();

    assert!(
        matches!(&err, AwsRuleError::UnknownSource { from, .. } if from == "prod-admin"),
        "{err}"
    );
    assert!(err.is_assume_role());
}
