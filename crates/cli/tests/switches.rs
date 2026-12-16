mod common;

use std::path::Path;

use common::{Running, output, spawn_run, store_secret, write_config};
use credshim_testkit::fake_secret;

const LIVE_DUMMY: &str = "sk-credshim-live-EEEEEEEEEEEEEEEEEEEEEEEEEEEEEE";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

async fn start(home: &Path) -> (Running, String, String) {
    let ca = home.join("ca").display().to_string();
    assert!(
        output(home, &["ca", "init", "--dir", &ca])
            .await
            .status
            .success()
    );
    let secret = fake_secret("switch-live");
    store_secret(home, "live", &secret);
    let config = write_config(
        home,
        &format!(
            "[status]\nsocket = \"{}\"\n\n[[rule]]\nname = \"live\"\nhost = \"api.live.test\"\nsecret = \"live\"\ndummy = \"{LIVE_DUMMY}\"\ninject = {{ header = \"authorization\" }}\noff_by_default = true\n",
            home.join("status.sock").display()
        ),
    );
    let proxy = spawn_run(home, &["--listen", "127.0.0.1:0", "--config", &config]).await;
    (proxy, config, secret)
}

#[tokio::test]
async fn the_admin_turns_a_rule_on_for_a_while_and_anyone_can_turn_it_back_off() {
    let home = tempfile::tempdir().unwrap();
    let (proxy, config, secret) = start(home.path()).await;

    let listed = output(home.path(), &["switches", "--config", &config]).await;
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    assert_eq!(text(&listed.stdout), "live off (its default)\n");

    let missing = output(home.path(), &["enable", "live", "--config", &config]).await;
    assert!(!missing.status.success());
    let stderr = text(&missing.stderr);
    assert!(
        stderr.contains("needs --for")
            && stderr.contains("docs: credshim docs configuration#switches"),
        "{stderr}"
    );

    let enabled = output(
        home.path(),
        &[
            "enable",
            "live",
            "--for",
            "30m",
            "--reason",
            "refund 123",
            "--config",
            &config,
        ],
    )
    .await;
    assert!(enabled.status.success(), "{}", text(&enabled.stderr));
    assert_eq!(
        text(&enabled.stdout),
        "live on for 30m more, then off (its default); reason: refund 123\n"
    );
    let saved = std::fs::read_to_string(home.path().join("config/credshim/switches.json")).unwrap();
    assert!(
        saved.contains("\"live\"") && saved.contains("\"on\""),
        "{saved}"
    );

    let disabled = output(home.path(), &["disable", "live", "--config", &config]).await;
    assert!(disabled.status.success(), "{}", text(&disabled.stderr));
    assert_eq!(text(&disabled.stdout), "live off (its default)\n");

    let stderr = proxy.wait_for_stderr("state=\"off\"").await;
    assert!(!stderr.contains(&secret));
}

#[tokio::test]
async fn an_unknown_switch_and_a_bad_duration_are_refused() {
    let home = tempfile::tempdir().unwrap();
    let (_proxy, config, _) = start(home.path()).await;

    let unknown = output(
        home.path(),
        &["enable", "nope", "--for", "1m", "--config", &config],
    )
    .await;
    assert!(!unknown.status.success());
    assert!(
        text(&unknown.stderr).contains("no rule has the switch \"nope\""),
        "{}",
        text(&unknown.stderr)
    );
    let bad = output(
        home.path(),
        &["enable", "live", "--for", "1w", "--config", &config],
    )
    .await;
    assert!(!bad.status.success());
    assert!(
        text(&bad.stderr).contains("use a number with s, m, h or d"),
        "{}",
        text(&bad.stderr)
    );
}
