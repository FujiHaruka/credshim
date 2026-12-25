mod common;

use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use common::write_config;
use credshim_secrets::SecretStore;
use credshim_testkit::fake_secret;
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};
use secrecy::ExposeSecret;

const WITH_CONTROLLING_TERMINAL: &str = r#"
use POSIX;
POSIX::setsid() >= 0 or die "setsid: $!";
ioctl(STDIN, $^O eq "darwin" ? 0x20007461 : 0x540E, 0) or die "TIOCSCTTY: $!";
exec @ARGV or die "exec: $!";
"#;

fn type_at_prompt(home: &Path, args: &[&str], input: &str) -> String {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(std::ffi::OsStr::from_bytes(name.to_bytes()))
        .unwrap();
    let mut master = std::fs::File::from(master);

    let mut child = Command::new("perl")
        .args(["-e", WITH_CONTROLLING_TERMINAL])
        .arg(env!("CARGO_BIN_EXE_credshim"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env_remove("CREDSHIM_LOG")
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .spawn()
        .unwrap();

    let mut reading = false;
    for _ in 0..600 {
        if tcgetattr(&slave).is_ok_and(|terminal| {
            !terminal
                .local_modes
                .intersects(LocalModes::ECHO | LocalModes::ICANON)
        }) {
            reading = true;
            break;
        }
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if reading {
        master.write_all(input.as_bytes()).unwrap();
    } else {
        let _ = child.kill();
    }
    drop(slave);
    let mut shown = Vec::new();
    let mut chunk = [0; 1024];
    while let Ok(read @ 1..) = master.read(&mut chunk) {
        shown.extend_from_slice(&chunk[..read]);
    }
    let status = child.wait().unwrap();
    let shown = String::from_utf8(shown).unwrap();
    assert!(reading && status.success(), "{status}: {shown}");
    shown
}

fn set_openai(input: &str) -> (String, String) {
    let home = tempfile::tempdir().unwrap();
    let config = write_config(home.path(), "");
    let shown = type_at_prompt(
        home.path(),
        &["secret", "set", "openai", "--config", &config],
        input,
    );
    let stored = credshim_secrets::AgeFileStore::new(home.path().join("secrets.age"), None)
        .get("openai")
        .unwrap()
        .unwrap()
        .expose_secret()
        .to_string();
    (shown, stored)
}

#[test]
fn a_typed_secret_shows_one_mask_per_character_and_never_the_value() {
    let real = fake_secret("masked-prompt");

    let (shown, stored) = set_openai(&format!("{real}\r"));

    assert_eq!(stored, real);
    assert!(!shown.contains(&real), "{shown}");
    let line = shown.lines().next().unwrap();
    assert_eq!(
        line,
        format!("value for openai: {}", "*".repeat(real.chars().count()))
    );
}

#[test]
fn erasing_a_character_erases_its_mask() {
    let real = fake_secret("masked-erase");

    let (shown, stored) = set_openai(&format!("{real}x\x7f\r"));

    assert_eq!(stored, real);
    let line = shown.lines().next().unwrap();
    assert_eq!(
        line,
        format!(
            "value for openai: {}\x08 \x08",
            "*".repeat(real.chars().count() + 1)
        )
    );
}
