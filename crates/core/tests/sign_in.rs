use credshim_core::{
    BodyVerdict, Destination, InjectSpec, Injector, RuleError, RuleSet, RuleSpec, Secrets, Verdict,
};
use http::Request;
use http::request::Parts;
use secrecy::SecretString;

const STAGING: Destination = Destination {
    host: "staging.example.test",
    port: 443,
};
const OTHER: Destination = Destination {
    host: "other.example.test",
    port: 443,
};
const DUMMY: &str = "credshim-staging-login-0123456789abcdef";
const PASSWORD: &str = "p@ss w=rd&\"quoted\"+more";
const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

fn spec(inject: InjectSpec) -> RuleSpec {
    RuleSpec {
        name: "login".to_string(),
        host: STAGING.host.to_string(),
        extra_hosts: Vec::new(),
        port: None,
        path_prefix: None,
        secret: "login".to_string(),
        dummy: Some(DUMMY.to_string()),
        inject,
        allow_methods: None,
        allow_paths: None,
        limits: Default::default(),
        base_url_prefix: None,
        env: None,
        off_by_default: false,
        without_dummy: false,
    }
}

fn form() -> InjectSpec {
    InjectSpec {
        form: Some("user[password]".to_string()),
        path: Some("/users/sign_in".to_string()),
        ..InjectSpec::default()
    }
}

fn json() -> InjectSpec {
    InjectSpec {
        json: Some("/user/password".to_string()),
        path: Some("/api/sign_in".to_string()),
        ..InjectSpec::default()
    }
}

fn injector(specs: Vec<RuleSpec>) -> Injector {
    let mut secrets = Secrets::new();
    secrets.insert("login", SecretString::from(PASSWORD));
    Injector::new(RuleSet::new(specs).unwrap(), secrets).unwrap()
}

fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Parts {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(()).unwrap().into_parts().0
}

fn posted(path: &str, media: &str) -> Parts {
    request("POST", path, &[("content-type", media)])
}

fn replaced(verdict: BodyVerdict) -> String {
    match verdict {
        BodyVerdict::Replaced { rules, body } => {
            assert_eq!(rules, vec!["login".to_string()]);
            String::from_utf8(body.to_vec()).unwrap()
        }
        other => panic!("expected a replaced body, got {other:?}"),
    }
}

fn rejected(spec: RuleSpec) -> RuleError {
    RuleSet::new(vec![spec]).unwrap_err()
}

#[test]
fn the_dummy_in_the_form_field_becomes_the_encoded_password() {
    let injector = injector(vec![spec(form())]);
    let parts = posted(
        "/users/sign_in",
        "application/x-www-form-urlencoded; charset=UTF-8",
    );
    let body = format!(
        "authenticity_token=abc&user%5Bemail%5D=a%40example.test&user%5Bpassword%5D={DUMMY}&commit=Log+in"
    );

    assert_eq!(injector.sign_in_rule(STAGING, &parts), Some("login"));
    let sent = replaced(
        injector
            .apply_to_body(STAGING, &parts, body.as_bytes())
            .unwrap(),
    );

    let pairs: Vec<(String, String)> = form_urlencoded::parse(sent.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("authenticity_token".to_string(), "abc".to_string()),
            ("user[email]".to_string(), "a@example.test".to_string()),
            ("user[password]".to_string(), PASSWORD.to_string()),
            ("commit".to_string(), "Log in".to_string()),
        ]
    );
    assert!(sent.starts_with(
        "authenticity_token=abc&user%5Bemail%5D=a%40example.test&user%5Bpassword%5D="
    ));
}

#[test]
fn the_dummy_in_the_json_field_becomes_the_escaped_password() {
    let injector = injector(vec![spec(json())]);
    let parts = posted("/api/sign_in", JSON);
    let body = format!(
        r#"{{"user": {{"email": "a@example.test", "password": "{DUMMY}"}}, "remember": 1.50}}"#
    );

    let sent = replaced(
        injector
            .apply_to_body(STAGING, &parts, body.as_bytes())
            .unwrap(),
    );

    let value: serde_json::Value = serde_json::from_str(&sent).unwrap();
    assert_eq!(value["user"]["password"], PASSWORD);
    assert!(sent.ends_with(r#""remember": 1.50}"#), "{sent}");
}

#[test]
fn the_body_is_read_only_for_a_post_of_the_rule_format_to_the_exact_path() {
    let injector = injector(vec![
        spec(form()),
        RuleSpec {
            name: "api".to_string(),
            secret: "login".to_string(),
            dummy: Some("credshim-api-0123456789abcdefghij".to_string()),
            ..spec(json())
        },
    ]);
    for parts in [
        request("PUT", "/users/sign_in", &[("content-type", FORM)]),
        posted("/users/sign_in/extra", FORM),
        posted("/users", FORM),
        posted("/users/sign_in", JSON),
        posted("/users/sign_in", "multipart/form-data; boundary=x"),
        request("POST", "/users/sign_in", &[]),
        request(
            "POST",
            "/users/sign_in",
            &[("content-type", FORM), ("content-encoding", "gzip")],
        ),
    ] {
        assert_eq!(injector.sign_in_rule(STAGING, &parts), None, "{parts:?}");
    }
    assert_eq!(
        injector.sign_in_rule(OTHER, &posted("/users/sign_in", FORM)),
        None
    );
    assert_eq!(
        injector.sign_in_rule(STAGING, &posted("/api/sign_in", JSON)),
        Some("api")
    );
}

#[test]
fn a_body_without_the_dummy_is_untouched() {
    let injector = injector(vec![spec(form())]);
    let parts = posted("/users/sign_in", FORM);
    let verdict = injector
        .apply_to_body(STAGING, &parts, b"user%5Bpassword%5D=typed-by-a-person")
        .unwrap();
    assert!(matches!(verdict, BodyVerdict::Untouched), "{verdict:?}");
}

#[test]
fn a_dummy_outside_the_field_is_refused() {
    let injector = injector(vec![spec(form())]);
    let parts = posted("/users/sign_in", FORM);
    for body in [
        format!("user%5Bemail%5D={DUMMY}&user%5Bpassword%5D={DUMMY}"),
        format!("user%5Bemail%5D={DUMMY}"),
        format!("user%5Bpassword%5D=x{DUMMY}"),
        format!("user%5Bpassword%5D={DUMMY}&user%5Bpassword%5D={DUMMY}"),
        format!("user%5Bpassword%5D={DUMMY}&user%5Bpassword%5D=other"),
        format!("{DUMMY}=1&user%5Bpassword%5D={DUMMY}"),
        format!("user%5Bpassword%5D={DUMMY}&note=%63{}", &DUMMY[1..]),
    ] {
        let verdict = injector
            .apply_to_body(STAGING, &parts, body.as_bytes())
            .unwrap();
        assert!(
            matches!(&verdict, BodyVerdict::Misplaced(rule) if rule == "login"),
            "{body}: {verdict:?}"
        );
    }
}

#[test]
fn a_json_dummy_outside_the_pointer_is_refused() {
    let injector = injector(vec![spec(json())]);
    let parts = posted("/api/sign_in", JSON);
    let escaped = format!("\\u0063{}", &DUMMY[1..]);
    for body in [
        format!(r#"{{"user": {{"email": "{DUMMY}"}}}}"#),
        format!(r#"{{"user": {{"password": "{DUMMY}", "name": "{DUMMY}"}}}}"#),
        format!(r#"{{"user": {{"password": "{DUMMY}"}}, "note": "{escaped}"}}"#),
        format!(r#"{{"user": {{"password": "{escaped}"}}}}"#),
        format!(r#"{{"user": {{"password": "x{DUMMY}"}}}}"#),
        format!(r#"{{"user": {{"password": ["{DUMMY}"]}}}}"#),
        format!(r#"{{"{DUMMY}": 1, "user": {{"password": "{DUMMY}"}}}}"#),
        format!(r#"{{"user": {{"password": "{DUMMY}"}}"#),
    ] {
        let verdict = injector
            .apply_to_body(STAGING, &parts, body.as_bytes())
            .unwrap();
        assert!(
            matches!(&verdict, BodyVerdict::Misplaced(rule) if rule == "login"),
            "{body}: {verdict:?}"
        );
    }
}

#[test]
fn a_method_override_or_a_path_outside_the_allow_list_is_not_allowed() {
    let injector = injector(vec![RuleSpec {
        allow_paths: Some(vec!["/elsewhere".to_string()]),
        ..spec(form())
    }]);
    let body = format!("user%5Bpassword%5D={DUMMY}");
    let verdict = injector
        .apply_to_body(STAGING, &posted("/users/sign_in", FORM), body.as_bytes())
        .unwrap();
    assert!(matches!(verdict, BodyVerdict::NotAllowed(_)), "{verdict:?}");

    let injector = self::injector(vec![spec(form())]);
    let overriding = [
        (
            request(
                "POST",
                "/users/sign_in",
                &[("content-type", FORM), ("x-http-method-override", "PUT")],
            ),
            body.clone(),
        ),
        (posted("/users/sign_in?_method=PATCH", FORM), body.clone()),
        (
            posted("/users/sign_in", FORM),
            format!("_method=put&{body}"),
        ),
    ];
    for (parts, body) in overriding {
        let verdict = injector
            .apply_to_body(STAGING, &parts, body.as_bytes())
            .unwrap();
        assert!(
            matches!(verdict, BodyVerdict::NotAllowed(_)),
            "{body}: {verdict:?}"
        );
    }
}

#[test]
fn a_rule_that_is_switched_off_refuses_its_dummy() {
    let injector = injector(vec![RuleSpec {
        off_by_default: true,
        ..spec(form())
    }]);
    let body = format!("user%5Bpassword%5D={DUMMY}");
    let verdict = injector
        .apply_to_body(STAGING, &posted("/users/sign_in", FORM), body.as_bytes())
        .unwrap();
    assert!(matches!(verdict, BodyVerdict::Off { .. }), "{verdict:?}");
}

#[test]
fn the_dummy_in_a_header_of_the_sign_in_request_is_not_replaced() {
    let injector = injector(vec![spec(form())]);
    let mut parts = request(
        "POST",
        "/users/sign_in",
        &[("content-type", FORM), ("x-api-key", DUMMY)],
    );
    assert_eq!(injector.apply(STAGING, &mut parts).unwrap(), Verdict::Pass);
    assert_eq!(parts.headers["x-api-key"], DUMMY);

    let mut parts = request("GET", "/", &[("x-api-key", DUMMY)]);
    assert_eq!(
        injector.apply(OTHER, &mut parts).unwrap(),
        Verdict::Denied("login".to_string())
    );
}

#[test]
fn a_sign_in_location_needs_an_exact_path_and_stands_alone() {
    for inject in [
        InjectSpec {
            form: Some("password".to_string()),
            ..InjectSpec::default()
        },
        InjectSpec {
            path: Some("/sign_in".to_string()),
            ..InjectSpec::default()
        },
        InjectSpec {
            header: Some("x-api-key".to_string()),
            ..form()
        },
        InjectSpec {
            basic: true,
            ..form()
        },
        InjectSpec {
            json: Some("/password".to_string()),
            ..form()
        },
    ] {
        assert_eq!(
            rejected(spec(inject)),
            RuleError::BodyLocation("login".to_string())
        );
    }
    assert!(matches!(
        rejected(spec(InjectSpec {
            path: Some("/a/../sign_in".to_string()),
            ..form()
        })),
        RuleError::InvalidBodyPath { .. }
    ));
    assert_eq!(
        rejected(spec(InjectSpec {
            form: Some(String::new()),
            ..form()
        })),
        RuleError::InvalidFormField("login".to_string())
    );
    for pointer in ["", "/", "password"] {
        assert_eq!(
            rejected(spec(InjectSpec {
                json: Some(pointer.to_string()),
                ..json()
            })),
            RuleError::InvalidJsonPointer("login".to_string())
        );
    }
    assert_eq!(
        rejected(RuleSpec {
            without_dummy: true,
            dummy: None,
            ..spec(form())
        }),
        RuleError::AttachLocation("login".to_string())
    );
}
