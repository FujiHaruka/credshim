use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use credshim_core::switch::{
    MAX_OFF, MAX_ON, MAX_REASON_CHARS, State, SwitchError, Switches, parse_duration,
};
use credshim_core::{Decision, Destination, InjectSpec, RuleSet, RuleSpec};
use http::Request;

const MINUTE: Duration = Duration::from_secs(60);

fn switches() -> Switches {
    let switches = Switches::default();
    switches.declare(BTreeMap::from([
        ("openai".to_string(), State::On),
        ("stripe-live".to_string(), State::Off),
    ]));
    switches
}

fn at(minutes: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000) + MINUTE * minutes as u32
}

#[test]
fn a_rule_follows_its_default_until_someone_moves_it() {
    let switches = switches();

    assert!(switches.is_on("openai", false, at(0)));
    assert!(!switches.is_on("stripe-live", true, at(0)));
    assert!(switches.is_on("never-declared", false, at(0)));
    assert!(!switches.is_on("never-declared", true, at(0)));
}

#[test]
fn an_enable_lasts_until_its_time_runs_out() {
    let switches = switches();

    let status = switches
        .set(
            "stripe-live",
            State::On,
            Some(MINUTE * 30),
            Some("refund"),
            at(0),
        )
        .unwrap();

    assert_eq!(status.state, State::On);
    assert_eq!(status.reason.as_deref(), Some("refund"));
    assert!(switches.is_on("stripe-live", true, at(29)));
    assert!(!switches.is_on("stripe-live", true, at(30)));
    assert!(switches.overrides(at(31)).is_empty());
}

#[test]
fn moving_away_from_the_default_needs_a_bounded_duration() {
    let switches = switches();

    assert!(matches!(
        switches.set("stripe-live", State::On, None, None, at(0)),
        Err(SwitchError::NeedsDuration { .. })
    ));
    assert!(matches!(
        switches.set("stripe-live", State::On, Some(MAX_ON + MINUTE), None, at(0)),
        Err(SwitchError::BadDuration { .. })
    ));
    assert!(matches!(
        switches.lower("openai", Some(MAX_OFF + MINUTE), None, at(0)),
        Err(SwitchError::BadDuration { .. })
    ));
    assert!(matches!(
        switches.set("stripe-live", State::On, Some(Duration::ZERO), None, at(0)),
        Err(SwitchError::BadDuration { .. })
    ));
    assert!(matches!(
        switches.set("nope", State::On, Some(MINUTE), None, at(0)),
        Err(SwitchError::Unknown(_))
    ));
    assert!(
        switches
            .set("stripe-live", State::Off, None, None, at(0))
            .is_ok()
    );
}

#[test]
fn lowering_ends_an_enable_but_never_shortens_a_disable() {
    let switches = switches();
    switches
        .set("stripe-live", State::On, Some(MINUTE * 30), None, at(0))
        .unwrap();

    let ended = switches.lower("stripe-live", None, None, at(1)).unwrap();
    assert_eq!(ended.state, State::Off);
    assert!(!switches.is_on("stripe-live", true, at(2)));

    let long = switches
        .lower("openai", Some(MINUTE * 120), Some("first"), at(0))
        .unwrap();
    let short = switches
        .lower("openai", Some(MINUTE), Some("second"), at(0))
        .unwrap();
    assert_eq!(short.until, long.until);
    assert_eq!(short.reason.as_deref(), Some("first"));
    assert!(!switches.is_on("openai", false, at(60)));

    let longer = switches
        .lower("openai", Some(MINUTE * 240), None, at(0))
        .unwrap();
    assert!(longer.until > long.until);
}

#[test]
fn only_the_admin_can_end_a_disable() {
    let switches = switches();
    switches
        .lower("openai", Some(MINUTE * 120), None, at(0))
        .unwrap();

    assert!(matches!(
        switches.lower("openai", None, None, at(1)),
        Err(SwitchError::NeedsDuration { .. })
    ));
    let back = switches
        .set("openai", State::On, None, None, at(1))
        .unwrap();
    assert_eq!(back.state, State::On);
    assert!(back.until.is_none());
    assert!(switches.is_on("openai", false, at(2)));
}

#[test]
fn a_reason_is_kept_short_and_printable() {
    let switches = switches();
    let reason = format!("line\u{1b}[31m\nnext{}", "x".repeat(500));

    let status = switches
        .lower("openai", Some(MINUTE), Some(&reason), at(0))
        .unwrap();

    let kept = status.reason.unwrap();
    assert_eq!(kept.chars().count(), MAX_REASON_CHARS);
    assert!(!kept.chars().any(char::is_control));
}

#[test]
fn saved_switches_come_back_and_expired_ones_do_not() {
    let switches = switches();
    switches
        .set("stripe-live", State::On, Some(MINUTE * 10), None, at(0))
        .unwrap();
    let saved = switches.overrides(at(0));

    let restarted = Switches::new(saved);
    assert!(restarted.is_on("stripe-live", true, at(5)));
    assert!(!restarted.is_on("stripe-live", true, at(10)));
}

#[test]
fn durations_read_like_the_cli_flags() {
    assert_eq!(parse_duration("30m"), Some(MINUTE * 30));
    assert_eq!(parse_duration("2h"), Some(MINUTE * 120));
    assert_eq!(parse_duration("1d"), Some(MINUTE * 1440));
    assert_eq!(parse_duration("45s"), Some(Duration::from_secs(45)));
    assert_eq!(parse_duration("30"), None);
    assert_eq!(parse_duration("m"), None);
    assert_eq!(parse_duration("1w"), None);
}

fn rule(name: &str, dummy: &str, off_by_default: bool) -> RuleSpec {
    RuleSpec {
        name: name.to_string(),
        host: "api.example.test".to_string(),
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

#[test]
fn a_rule_off_by_default_says_so_in_its_switch() {
    let rules = RuleSet::new(vec![
        rule("live", "credshim-live-AAAAAAAAAAAAAAAAAAAAAAAAAA", true),
        rule("test", "credshim-test-BBBBBBBBBBBBBBBBBBBBBBBBBB", false),
    ])
    .unwrap();

    let switches: Vec<(&str, bool)> = rules
        .rules()
        .iter()
        .map(|rule| (rule.switch().name.as_str(), rule.switch().off_by_default))
        .collect();
    assert_eq!(switches, [("live", true), ("test", false)]);
    let (parts, ()) = Request::get("https://api.example.test/v1")
        .header(
            "authorization",
            "Bearer credshim-live-AAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .body(())
        .unwrap()
        .into_parts();
    let elsewhere = Destination {
        host: "attacker.example.test",
        port: 443,
    };
    assert!(matches!(rules.decide(elsewhere, &parts), Decision::Deny(_)));
}

#[test]
fn lowering_never_ends_a_disable_that_a_reload_made_the_default() {
    let switches = switches();
    let declare = |state| switches.declare(BTreeMap::from([("openai".to_string(), state)]));
    switches
        .set("openai", State::Off, Some(MINUTE * 60), None, at(0))
        .unwrap();
    declare(State::Off);

    switches.lower("openai", None, None, at(1)).unwrap();
    declare(State::On);

    assert!(!switches.is_on("openai", false, at(2)));
    assert!(switches.is_on("openai", false, at(60)));
}
