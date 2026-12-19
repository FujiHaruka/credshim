use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use credshim_core::{
    Destination, InjectSpec, Injector, RuleError, RuleSet, RuleSpec, Secrets, Verdict,
};
use http::Request;
use http::request::Parts;
use secrecy::SecretString;

const STAGING: Destination = Destination {
    host: "staging.example.test",
    port: 443,
};
const API: Destination = Destination {
    host: "api.example.test",
    port: 443,
};
const PASSWORD: &str = "real-staging-password";
const TOKEN: &str = "real-api-token-0123456789";

fn spec(name: &str, host: &str, inject: InjectSpec) -> RuleSpec {
    RuleSpec {
        name: name.to_string(),
        host: host.to_string(),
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
        without_dummy: true,
    }
}

fn basic_as(user: &str) -> InjectSpec {
    InjectSpec {
        basic: true,
        user: Some(user.to_string()),
        ..InjectSpec::default()
    }
}

fn bearer() -> InjectSpec {
    InjectSpec {
        header: Some("authorization".to_string()),
        prefix: Some("Bearer ".to_string()),
        ..InjectSpec::default()
    }
}

fn staging() -> RuleSpec {
    spec("staging", STAGING.host, basic_as("alice"))
}

fn api() -> RuleSpec {
    spec("api", API.host, bearer())
}

fn injector(specs: Vec<RuleSpec>) -> Injector {
    let mut secrets = Secrets::new();
    secrets.insert("staging", SecretString::from(PASSWORD));
    secrets.insert("api", SecretString::from(TOKEN));
    Injector::new(RuleSet::new(specs).unwrap(), secrets).unwrap()
}

fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Parts {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(()).unwrap().into_parts().0
}

fn authorization(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get("authorization")
        .map(|value| value.to_str().unwrap())
}

fn rejected(spec: RuleSpec) -> RuleError {
    RuleSet::new(vec![spec]).unwrap_err()
}

#[test]
fn basic_credentials_are_attached_to_a_request_that_has_none() {
    let mut parts = request("GET", "/", &[]);
    let verdict = injector(vec![staging()])
        .apply(STAGING, &mut parts)
        .unwrap();
    assert_eq!(verdict, Verdict::Injected(vec!["staging".to_string()]));
    let expected = format!("Basic {}", STANDARD.encode(format!("alice:{PASSWORD}")));
    assert_eq!(authorization(&parts), Some(expected.as_str()));
    assert!(parts.headers.get("authorization").unwrap().is_sensitive());
}

#[test]
fn a_header_is_attached_with_its_prefix() {
    let mut parts = request("GET", "/v1/items", &[]);
    let verdict = injector(vec![api()]).apply(API, &mut parts).unwrap();
    assert_eq!(verdict, Verdict::Injected(vec!["api".to_string()]));
    let expected = format!("Bearer {TOKEN}");
    assert_eq!(authorization(&parts), Some(expected.as_str()));
}

#[test]
fn a_request_that_already_carries_the_header_is_left_alone() {
    let injector = injector(vec![staging()]);
    let own = format!("Basic {}", STANDARD.encode("bob:his-own-password"));
    let mut parts = request("GET", "/", &[("authorization", &own)]);
    assert_eq!(injector.apply(STAGING, &mut parts).unwrap(), Verdict::Pass);
    assert_eq!(authorization(&parts), Some(own.as_str()));
}

#[test]
fn nothing_is_attached_outside_the_binding() {
    let mut on_path = staging();
    on_path.path_prefix = Some("/app".to_string());
    on_path.port = Some(8443);
    let injector = injector(vec![on_path]);
    for (dest, path) in [
        (STAGING, "/app/home"),
        (
            Destination {
                host: STAGING.host,
                port: 8443,
            },
            "/other",
        ),
        (
            Destination {
                host: "elsewhere.example.test",
                port: 8443,
            },
            "/app/home",
        ),
    ] {
        let mut parts = request("GET", path, &[]);
        assert_eq!(injector.apply(dest, &mut parts).unwrap(), Verdict::Pass);
        assert_eq!(authorization(&parts), None);
    }
    let mut parts = request("GET", "/app/home", &[]);
    let dest = Destination {
        host: STAGING.host,
        port: 8443,
    };
    assert!(matches!(
        injector.apply(dest, &mut parts).unwrap(),
        Verdict::Injected(_)
    ));
}

#[test]
fn the_base_url_path_never_attaches() {
    let injector = injector(vec![staging()]);
    let mut parts = request("GET", "/", &[]);
    assert_eq!(
        injector
            .apply_without_attaching(STAGING, &mut parts)
            .unwrap(),
        Verdict::Pass
    );
    assert_eq!(authorization(&parts), None);
}

#[test]
fn a_rule_switched_off_attaches_nothing_and_refuses_nothing() {
    let mut off = staging();
    off.off_by_default = true;
    let mut parts = request("POST", "/", &[]);
    assert_eq!(
        injector(vec![off]).apply(STAGING, &mut parts).unwrap(),
        Verdict::Pass
    );
    assert_eq!(authorization(&parts), None);
}

#[test]
fn a_request_another_site_makes_the_browser_send_is_not_signed_in() {
    let injector = injector(vec![staging()]);
    for headers in [
        vec![
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
        ],
        vec![
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "websocket"),
            ("sec-fetch-dest", "websocket"),
            ("upgrade", "websocket"),
            ("connection", "upgrade"),
            ("origin", "https://elsewhere.example"),
        ],
        vec![
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "iframe"),
        ],
        vec![
            ("sec-fetch-site", "Cross-Site"),
            ("sec-fetch-mode", "no-cors"),
            ("sec-fetch-dest", "image"),
        ],
        vec![("sec-fetch-site", "somewhere-new")],
        vec![("origin", "https://elsewhere.example")],
        vec![("origin", "null")],
        vec![("origin", "https://staging.example.test:8443")],
    ] {
        let mut parts = request("GET", "/", &headers);
        assert_eq!(
            injector.apply(STAGING, &mut parts).unwrap(),
            Verdict::Pass,
            "{headers:?}"
        );
        assert_eq!(authorization(&parts), None, "{headers:?}");
    }
}

#[test]
fn a_form_another_site_posts_is_not_signed_in() {
    let mut parts = request(
        "POST",
        "/",
        &[
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
            ("origin", "https://elsewhere.example"),
        ],
    );
    assert_eq!(
        injector(vec![staging()])
            .apply(STAGING, &mut parts)
            .unwrap(),
        Verdict::Pass
    );
    assert_eq!(authorization(&parts), None);
}

#[test]
fn the_site_itself_a_typed_address_and_a_followed_link_are_signed_in() {
    let signer = injector(vec![staging()]);
    for headers in [
        vec![("sec-fetch-site", "none"), ("sec-fetch-mode", "navigate")],
        vec![
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "websocket"),
            ("origin", "https://staging.example.test"),
        ],
        vec![("sec-fetch-site", "same-site"), ("sec-fetch-mode", "cors")],
        vec![
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ],
        vec![("origin", "https://Staging.example.test")],
        vec![],
    ] {
        let mut parts = request("GET", "/", &headers);
        assert_eq!(
            signer.apply(STAGING, &mut parts).unwrap(),
            Verdict::Injected(vec!["staging".to_string()]),
            "{headers:?}"
        );
    }
    let mut on_port = staging();
    on_port.port = Some(8443);
    let dest = Destination {
        host: STAGING.host,
        port: 8443,
    };
    let mut parts = request(
        "POST",
        "/",
        &[("origin", "https://staging.example.test:8443")],
    );
    assert!(matches!(
        injector(vec![on_port]).apply(dest, &mut parts).unwrap(),
        Verdict::Injected(_)
    ));
}

#[test]
fn a_request_outside_the_allow_lists_is_refused() {
    let mut read_only = staging();
    read_only.allow_methods = Some(vec!["GET".to_string(), "HEAD".to_string()]);
    let injector = injector(vec![read_only]);
    let mut parts = request("POST", "/form", &[]);
    assert_eq!(
        injector.apply(STAGING, &mut parts).unwrap(),
        Verdict::NotAllowed("staging".to_string())
    );
    assert_eq!(authorization(&parts), None);
    let mut parts = request("HEAD", "/", &[]);
    assert!(matches!(
        injector.apply(STAGING, &mut parts).unwrap(),
        Verdict::Injected(_)
    ));
}

#[test]
fn a_rule_with_a_dummy_still_replaces_it() {
    let dummy = "credshim-staging-0123456789abcdefghij";
    let mut both = staging();
    both.dummy = Some(dummy.to_string());
    let sent = format!("Basic {}", STANDARD.encode(format!("carol:{dummy}")));
    let mut parts = request("GET", "/", &[("authorization", &sent)]);
    assert!(matches!(
        injector(vec![both]).apply(STAGING, &mut parts).unwrap(),
        Verdict::Injected(_)
    ));
    let expected = format!("Basic {}", STANDARD.encode(format!("carol:{PASSWORD}")));
    assert_eq!(authorization(&parts), Some(expected.as_str()));
}

#[test]
fn an_echoed_secret_is_scrubbed_without_a_dummy_to_put_back() {
    let scrubber = injector(vec![staging()]).scrubber();
    let echoed = format!("you sent {PASSWORD}");
    let clean = scrubber.scrub(echoed.as_bytes()).unwrap();
    assert_eq!(clean, b"you sent credshim-scrubbed");
    let encoded = STANDARD.encode(format!("alice:{PASSWORD}"));
    let clean = scrubber.scrub(encoded.as_bytes()).unwrap();
    assert!(!String::from_utf8_lossy(&clean).contains(&encoded));
}

#[test]
fn rules_that_cannot_attach_are_rejected() {
    let mut no_dummy = staging();
    no_dummy.without_dummy = false;
    no_dummy.inject.user = None;
    assert_eq!(
        rejected(no_dummy),
        RuleError::MissingDummy("staging".to_string())
    );

    let mut env = staging();
    env.env = Some("STAGING_PASSWORD".to_string());
    assert_eq!(
        rejected(env),
        RuleError::EnvWithoutDummy("staging".to_string())
    );

    let mut base_url = staging();
    base_url.base_url_prefix = Some("/staging".to_string());
    assert_eq!(
        rejected(base_url),
        RuleError::AttachWithBaseUrl("staging".to_string())
    );

    for inject in [
        InjectSpec {
            query: Some("key".to_string()),
            ..InjectSpec::default()
        },
        InjectSpec {
            header: Some("x-api-key".to_string()),
            basic: true,
            user: Some("alice".to_string()),
            ..InjectSpec::default()
        },
        InjectSpec {
            basic: true,
            user: Some("alice".to_string()),
            query: Some("key".to_string()),
            ..InjectSpec::default()
        },
    ] {
        assert_eq!(
            rejected(spec("staging", STAGING.host, inject)),
            RuleError::AttachLocation("staging".to_string())
        );
    }

    let mut user_unused = staging();
    user_unused.without_dummy = false;
    user_unused.dummy = Some("credshim-staging-0123456789abcdefghij".to_string());
    assert_eq!(
        rejected(user_unused),
        RuleError::AttachFormatUnused("staging".to_string())
    );
    let mut prefix_on_basic = staging();
    prefix_on_basic.inject.prefix = Some("Basic ".to_string());
    assert_eq!(
        rejected(prefix_on_basic),
        RuleError::AttachFormatUnused("staging".to_string())
    );
    let mut user_on_header = api();
    user_on_header.inject.user = Some("alice".to_string());
    assert_eq!(
        rejected(user_on_header),
        RuleError::AttachFormatUnused("api".to_string())
    );

    let mut no_user = staging();
    no_user.inject.user = None;
    assert_eq!(
        rejected(no_user),
        RuleError::MissingBasicUser("staging".to_string())
    );
    for user in ["al:ice", "al\nice"] {
        assert_eq!(
            rejected(spec("staging", STAGING.host, basic_as(user))),
            RuleError::InvalidBasicUser("staging".to_string())
        );
    }

    for header in ["keep-alive", "proxy-connection"] {
        let mut dropped = api();
        dropped.inject.header = Some(header.to_string());
        assert_eq!(
            rejected(dropped),
            RuleError::InvalidHeader {
                rule: "api".to_string(),
                header: header.to_string(),
            }
        );
    }

    let mut bad_prefix = api();
    bad_prefix.inject.prefix = Some("Bearer\r\n".to_string());
    assert_eq!(
        rejected(bad_prefix),
        RuleError::InvalidAttachPrefix("api".to_string())
    );
}

#[test]
fn two_rules_cannot_attach_to_the_same_destination() {
    let mut other = spec("other", "other.example.test", basic_as("bob"));
    other.extra_hosts = vec![STAGING.host.to_string()];
    assert_eq!(
        RuleSet::new(vec![staging(), other]).unwrap_err(),
        RuleError::OverlappingAttach(
            "staging".to_string(),
            "other".to_string(),
            "staging.example.test:443".to_string()
        )
    );
    let mut elsewhere = spec("other", STAGING.host, basic_as("bob"));
    elsewhere.port = Some(8443);
    assert!(RuleSet::new(vec![staging(), elsewhere]).is_ok());
}
