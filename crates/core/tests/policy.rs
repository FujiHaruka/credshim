use std::time::{Duration, Instant, SystemTime};

use credshim_core::{
    Destination, Injector, Limiter, Limits, OverLimit, Policy, PolicyError, RuleError, RuleSet,
    RuleSpec, Secrets, Verdict,
};
use http::{HeaderMap, Method, Request, Uri};
use secrecy::SecretString;

const DUMMY: &str = "sk-credshim-openai-AAAAAAAAAAAAAAAAAAAAAAAA";
const OPENAI: Destination = Destination {
    host: "api.openai.com",
    port: 443,
};

fn spec(extra: &str) -> RuleSpec {
    toml::from_str(&format!(
        r#"
name = "openai"
host = "api.openai.com"
secret = "openai"
dummy = "{DUMMY}"
inject = {{ header = "authorization" }}
{extra}
"#
    ))
    .unwrap()
}

fn injector(extra: &str) -> Injector {
    let mut secrets = Secrets::new();
    secrets.insert("openai", SecretString::from("real-openai-key"));
    Injector::new(RuleSet::new(vec![spec(extra)]).unwrap(), secrets).unwrap()
}

fn apply(injector: &Injector, method: Method, path: &str, with_dummy: bool) -> Verdict {
    let mut builder = Request::builder().method(method).uri(path);
    if with_dummy {
        builder = builder.header("authorization", format!("Bearer {DUMMY}"));
    }
    let (mut parts, ()) = builder.body(()).unwrap().into_parts();
    injector.apply(OPENAI, &mut parts).unwrap()
}

#[test]
fn allow_lists_admit_only_listed_methods_and_path_subtrees() {
    let injector = injector(
        r#"allow_methods = ["post"]
allow_paths = ["/v1/chat/completions", "/v1/embeddings"]"#,
    );

    for path in [
        "/v1/chat/completions",
        "/v1/chat/completions/abc",
        "/v1/chat/completions/100%25%20done",
        "/v1/chat/completions/100%",
        "/v1/embeddings",
    ] {
        assert_eq!(
            apply(&injector, Method::POST, path, true),
            Verdict::Injected(vec!["openai".into()]),
            "{path}"
        );
    }
    for path in [
        "/v1/organization/api_keys",
        "/v1/chat/completionsX",
        "/v1/chat/completions/../../organization",
        "/v1/chat/completions/..;/..;/organization",
        "/v1/chat/completions/.;/x",
        "/v1/chat/completions/%2e%2e/x",
        "/v1/chat%2fcompletions",
        "/v1/chat/completions/..%3b/..%3b/organization",
        "/v1/chat/completions/%252e%252e/%252e%252e/organization",
        "/v1/chat/completions/%25252e%25252e/organization",
        "/v1/chat/completions/%%32%65%%32%65/organization",
        "/v1/chat/completions/x%252f..%252f..%252forganization",
    ] {
        assert_eq!(
            apply(&injector, Method::POST, path, true),
            Verdict::NotAllowed("openai".into()),
            "{path}"
        );
    }
    assert_eq!(
        apply(&injector, Method::GET, "/v1/chat/completions", true),
        Verdict::NotAllowed("openai".into())
    );
}

fn apply_with(
    injector: &Injector,
    method: Method,
    uri: &str,
    header: Option<(&str, &str)>,
) -> Verdict {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {DUMMY}"));
    if let Some((name, value)) = header {
        builder = builder.header(name, value);
    }
    let (mut parts, ()) = builder.body(()).unwrap().into_parts();
    injector.apply(OPENAI, &mut parts).unwrap()
}

#[test]
fn method_overrides_must_name_a_listed_method() {
    let post_only = injector(r#"allow_methods = ["post"]"#);
    let get_and_post = injector(r#"allow_methods = ["get", "post"]"#);
    let unlisted = injector(r#"allow_paths = ["/v1"]"#);
    for name in [
        "x-http-method-override",
        "X-HTTP-Method",
        "x-method-override",
    ] {
        for (injector, value, expected) in [
            (&post_only, "DELETE", Verdict::NotAllowed("openai".into())),
            (&post_only, "get", Verdict::NotAllowed("openai".into())),
            (&post_only, "", Verdict::NotAllowed("openai".into())),
            (
                &get_and_post,
                " get ",
                Verdict::Injected(vec!["openai".into()]),
            ),
            (
                &get_and_post,
                "DELETE",
                Verdict::NotAllowed("openai".into()),
            ),
            (
                &unlisted,
                "DELETE",
                Verdict::Injected(vec!["openai".into()]),
            ),
        ] {
            assert_eq!(
                apply_with(injector, Method::POST, "/v1/files/abc", Some((name, value))),
                expected,
                "{name}: {value:?}"
            );
        }
    }
    for (injector, query, expected) in [
        (
            &post_only,
            "_method=DELETE",
            Verdict::NotAllowed("openai".into()),
        ),
        (
            &post_only,
            "a=1&_method=delete",
            Verdict::NotAllowed("openai".into()),
        ),
        (
            &post_only,
            "_method=POST&_method=DELETE",
            Verdict::NotAllowed("openai".into()),
        ),
        (
            &post_only,
            "method=DELETE",
            Verdict::Injected(vec!["openai".into()]),
        ),
        (
            &get_and_post,
            "_method=GET",
            Verdict::Injected(vec!["openai".into()]),
        ),
        (
            &unlisted,
            "_method=DELETE",
            Verdict::Injected(vec!["openai".into()]),
        ),
    ] {
        assert_eq!(
            apply_with(
                injector,
                Method::POST,
                &format!("/v1/files/abc?{query}"),
                None
            ),
            expected,
            "{query}"
        );
    }
}

#[test]
fn path_override_headers_are_refused_when_paths_are_listed() {
    let listed = injector(r#"allow_paths = ["/v1/chat"]"#);
    let unlisted = injector(r#"allow_methods = ["post"]"#);
    for name in ["X-Original-URL", "x-rewrite-url"] {
        let header = Some((name, "/v1/organization/api_keys"));
        assert_eq!(
            apply_with(&listed, Method::POST, "/v1/chat", header),
            Verdict::NotAllowed("openai".into()),
            "{name}"
        );
        assert_eq!(
            apply_with(&unlisted, Method::POST, "/v1/chat", header),
            Verdict::Injected(vec!["openai".into()]),
            "{name}"
        );
    }
}

#[test]
fn requests_without_the_dummy_are_not_policed() {
    let injector = injector(r#"allow_paths = ["/v1/chat/completions"]"#);

    assert_eq!(
        apply(&injector, Method::DELETE, "/v1/organization", false),
        Verdict::Pass
    );
}

#[test]
fn invalid_policies_are_rejected() {
    for (extra, expected) in [
        ("allow_methods = []", PolicyError::NoMethods),
        (
            r#"allow_methods = ["GE T"]"#,
            PolicyError::InvalidMethod("GE T".into()),
        ),
        ("allow_paths = []", PolicyError::NoPaths),
        (
            r#"allow_paths = ["/v1/../admin"]"#,
            PolicyError::InvalidPath("/v1/../admin".into()),
        ),
        (
            r#"allow_paths = ["v1"]"#,
            PolicyError::InvalidPath("v1".into()),
        ),
        (
            r#"allow_paths = ["/", "/\u001b[1A\r"]"#,
            PolicyError::InvalidPath("/\u{1b}[1A\r".into()),
        ),
        ("limits = { per_minute = 0 }", PolicyError::ZeroLimit),
    ] {
        let err = RuleSet::new(vec![spec(extra)]).unwrap_err();
        assert_eq!(
            err,
            RuleError::InvalidPolicy {
                rule: "openai".into(),
                source: expected
            },
            "{extra}"
        );
    }
}

#[test]
fn unknown_limit_keys_are_rejected() {
    let err = toml::from_str::<RuleSpec>(&format!(
        r#"
name = "openai"
host = "api.openai.com"
secret = "openai"
dummy = "{DUMMY}"
inject = {{ header = "authorization" }}
limits = {{ per_hour = 3 }}
"#
    ))
    .unwrap_err();
    assert!(err.to_string().contains("per_hour"), "{err}");
}

fn limits(per_minute: Option<u32>, per_day: Option<u32>, concurrent: Option<u32>) -> Limits {
    Limits {
        per_minute,
        per_day,
        concurrent,
    }
}

#[test]
fn per_minute_limit_uses_a_sliding_window() {
    let limiter = Limiter::default();
    let rule = [("r", limits(Some(2), None, None))];
    let start = Instant::now();
    let wall = SystemTime::now();

    assert!(limiter.admit(rule, start, wall).is_ok());
    assert!(
        limiter
            .admit(rule, start + Duration::from_secs(30), wall)
            .is_ok()
    );
    assert_eq!(
        limiter
            .admit(rule, start + Duration::from_secs(59), wall)
            .unwrap_err(),
        OverLimit {
            rule: "r".into(),
            limit: "per_minute",
            retry_after: Some(Duration::from_secs(1)),
        }
    );
    assert!(
        limiter
            .admit(rule, start + Duration::from_secs(60), wall)
            .is_ok()
    );
    assert!(
        limiter
            .admit(rule, start + Duration::from_secs(61), wall)
            .is_err()
    );
}

#[test]
fn per_day_limit_resets_at_the_utc_day_boundary() {
    let limiter = Limiter::default();
    let rule = [("r", limits(None, Some(1), None))];
    let now = Instant::now();
    let day = SystemTime::UNIX_EPOCH + Duration::from_secs(20_000 * 86_400);

    assert!(
        limiter
            .admit(rule, now, day + Duration::from_secs(10))
            .is_ok()
    );
    assert_eq!(
        limiter
            .admit(rule, now, day + Duration::from_secs(86_399))
            .unwrap_err()
            .retry_after,
        Some(Duration::from_secs(1))
    );
    assert!(
        limiter
            .admit(rule, now, day + Duration::from_secs(86_400))
            .is_ok()
    );
}

#[test]
fn a_clock_that_steps_back_does_not_reset_the_day() {
    let limiter = Limiter::default();
    let rule = [("r", limits(None, Some(1), None))];
    let now = Instant::now();
    let day = |n: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(n * 86_400);

    assert!(limiter.admit(rule, now, day(20_000)).is_ok());
    assert!(limiter.admit(rule, now, day(19_999)).is_err());
}

#[test]
fn an_earlier_instant_does_not_open_a_fuller_minute() {
    let limiter = Limiter::default();
    let rule = [("r", limits(Some(1), None, None))];
    let start = Instant::now();
    let wall = SystemTime::now();

    assert!(
        limiter
            .admit(rule, start + Duration::from_secs(61), wall)
            .is_ok()
    );
    assert!(limiter.admit(rule, start, wall).is_err());
}

#[test]
fn a_rule_named_twice_is_counted_once() {
    let limiter = Limiter::default();
    let rule = ("r", limits(None, None, Some(1)));

    let _held = limiter
        .admit([rule, rule], Instant::now(), SystemTime::now())
        .unwrap();
    assert!(
        limiter
            .admit([rule], Instant::now(), SystemTime::now())
            .is_err()
    );
}

#[test]
fn concurrency_permits_are_returned_on_drop() {
    let limiter = Limiter::default();
    let rule = [("r", limits(None, None, Some(1)))];
    let now = Instant::now();
    let wall = SystemTime::now();

    let first = limiter.admit(rule, now, wall).unwrap();
    assert!(limiter.admit(rule, now, wall).is_err());
    drop(first);
    assert!(limiter.admit(rule, now, wall).is_ok());
}

#[test]
fn a_refused_request_consumes_no_quota_of_other_rules() {
    let limiter = Limiter::default();
    let now = Instant::now();
    let wall = SystemTime::now();
    let open = ("open", limits(Some(1), None, None));
    let full = ("full", limits(None, None, Some(1)));

    let _held = limiter.admit([full], now, wall).unwrap();
    let over = limiter.admit([open, full], now, wall).unwrap_err();
    assert_eq!(
        (over.rule.as_str(), over.limit, over.retry_after),
        ("full", "concurrent", None)
    );
    assert!(limiter.admit([open], now, wall).is_ok());
}

#[test]
fn policy_without_lists_allows_everything() {
    let policy = Policy::new(None, None, Limits::default()).unwrap();
    assert!(policy.allows(
        &Method::DELETE,
        &Uri::from_static("/anything/../x"),
        &HeaderMap::new()
    ));
}

#[test]
fn extra_hosts_take_the_real_key_under_the_same_allow_lists() {
    let injector = injector(
        r#"extra_hosts = ["uploads.openai.com"]
allow_paths = ["/v1/files"]"#,
    );
    let send = |host: &str, path: &str| {
        let (mut parts, ()) = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("authorization", format!("Bearer {DUMMY}"))
            .body(())
            .unwrap()
            .into_parts();
        let verdict = injector
            .apply(Destination { host, port: 443 }, &mut parts)
            .unwrap();
        (verdict, parts.headers["authorization"].clone())
    };

    for host in ["api.openai.com", "uploads.openai.com"] {
        assert_eq!(
            send(host, "/v1/files"),
            (
                Verdict::Injected(vec!["openai".into()]),
                "Bearer real-openai-key".parse().unwrap()
            ),
            "{host}"
        );
        assert_eq!(
            send(host, "/v1/organization").0,
            Verdict::NotAllowed("openai".into()),
            "{host}"
        );
    }
    assert_eq!(
        send("uploads.example.test", "/v1/files").0,
        Verdict::Denied("openai".into())
    );
}

#[test]
fn every_extra_host_must_be_a_dns_name() {
    let err = RuleSet::new(vec![spec(r#"extra_hosts = ["Uploads.OpenAI.com:443"]"#)]).unwrap_err();

    assert!(matches!(err, RuleError::InvalidHost { .. }), "{err:?}");
}
