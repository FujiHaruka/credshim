use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use credshim_core::switch::State;
use credshim_mitm::{Stats, Switchboard, View, ViewAnswer, ViewRequest, ask_view, serve_view};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Fixture {
    dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    audit: std::path::PathBuf,
    board: Arc<Switchboard>,
    view: Arc<View>,
    _server: tokio::task::JoinHandle<()>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("view.sock");
        let audit = dir.path().join("audit.jsonl");
        let board = Arc::new(Switchboard::open(Some(dir.path().join("switches.json"))));
        board.declare(BTreeMap::from([
            ("live".to_string(), State::Off),
            ("openai".to_string(), State::On),
        ]));
        let view = Arc::new(View::new(
            Arc::new(Stats::new(["live", "openai"])),
            board.clone(),
            Some(audit.clone()),
        ));
        let server = serve_view(&socket, view.clone()).unwrap();
        Self {
            dir,
            socket,
            audit,
            board,
            view,
            _server: server,
        }
    }

    async fn ask(&self, request: ViewRequest) -> ViewAnswer {
        ask_view(&self.socket, &request).await.unwrap()
    }

    fn append(&self, text: &str) {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.audit)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }
}

fn line(id: &str) -> String {
    format!("{{\"timestamp\":\"t\",\"fields\":{{\"id\":\"{id}\",\"decision\":\"pass\"}}}}\n")
}

fn ids(answer: &ViewAnswer) -> (Vec<String>, u64) {
    match answer {
        ViewAnswer::Audit { entries, next } => (
            entries
                .iter()
                .map(|entry| entry["fields"]["id"].as_str().unwrap().to_string())
                .collect(),
            *next,
        ),
        other => panic!("not an audit answer: {other:?}"),
    }
}

#[tokio::test]
async fn the_overview_shows_the_counters_the_switches_and_the_rules() {
    let fixture = Fixture::new();
    fixture
        .view
        .set_policy(serde_json::json!([{"kind": "rule", "name": "openai"}]));
    match fixture.ask(ViewRequest::Overview).await {
        ViewAnswer::Overview {
            counts,
            switches,
            policy,
            audit,
            ..
        } => {
            assert!(counts.contains_key("live") && counts.contains_key("openai"));
            let live = switches.iter().find(|s| s.name == "live").unwrap();
            assert_eq!(live.state, State::Off);
            assert_eq!(policy[0]["name"], "openai");
            assert!(audit);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_audit_log_is_read_from_the_end_and_then_followed() {
    let fixture = Fixture::new();
    assert_eq!(
        ids(&fixture
            .ask(ViewRequest::Audit {
                from: None,
                last: 10
            })
            .await),
        (Vec::new(), 0),
        "a log not written yet is empty"
    );
    for n in 0..5 {
        fixture.append(&line(&format!("a{n}")));
    }
    fixture.append("not json\n");
    let (first, next) = ids(&fixture
        .ask(ViewRequest::Audit {
            from: None,
            last: 3,
        })
        .await);
    assert_eq!(
        first,
        ["a2", "a3", "a4"],
        "the last 3 entries; a line that is not JSON is skipped"
    );

    fixture.append(&line("b0"));
    fixture.append("{\"timestamp\":\"t\",\"fields\":{\"id\":\"partial");
    let (more, after) = ids(&fixture
        .ask(ViewRequest::Audit {
            from: Some(next),
            last: 1,
        })
        .await);
    assert_eq!(more, ["b0"], "a line still being written waits");
    fixture.append("\"}}\n");
    let (rest, end) = ids(&fixture
        .ask(ViewRequest::Audit {
            from: Some(after),
            last: 1,
        })
        .await);
    assert_eq!(rest, ["partial"]);
    assert_eq!(end, std::fs::metadata(&fixture.audit).unwrap().len());

    std::fs::write(&fixture.audit, line("rotated")).unwrap();
    let (rotated, _) = ids(&fixture
        .ask(ViewRequest::Audit {
            from: Some(end),
            last: 1,
        })
        .await);
    assert_eq!(rotated, ["rotated"], "a shorter log starts over");
}

#[tokio::test]
async fn the_view_socket_turns_switches_off_but_never_on() {
    let fixture = Fixture::new();
    match fixture
        .ask(ViewRequest::Off {
            name: "openai".into(),
            for_secs: Some(600),
            reason: Some("done".into()),
        })
        .await
    {
        ViewAnswer::Switch { switch } => assert_eq!(switch.state, State::Off),
        other => panic!("{other:?}"),
    }

    // The status socket's request to turn a switch on means nothing here.
    for request in [
        r#"{"op":"set","name":"live","state":"on","for_secs":60}"#,
        r#"{"request":"set","name":"live","state":"on","for_secs":60}"#,
        r#"{"request":"on","name":"live","for_secs":60}"#,
    ] {
        let mut stream = tokio::net::UnixStream::connect(&fixture.socket)
            .await
            .unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut body = String::new();
        stream.read_to_string(&mut body).await.unwrap();
        assert!(
            matches!(
                serde_json::from_str(&body).unwrap(),
                ViewAnswer::Error { .. }
            ),
            "{request}: {body}"
        );
    }
    let states: BTreeMap<String, State> = fixture
        .board
        .list()
        .into_iter()
        .map(|status| (status.name, status.state))
        .collect();
    assert_eq!(states["live"], State::Off);
    assert_eq!(states["openai"], State::Off);
}

#[tokio::test]
async fn the_view_socket_is_private_unless_other_users_are_named() {
    let fixture = Fixture::new();
    let mode = std::fs::metadata(&fixture.socket)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let socket = fixture.dir.path().join("shared.sock");
    let own = rustix::process::geteuid().as_raw();
    let view = Arc::new(
        View::new(Arc::new(Stats::new(["live"])), fixture.board.clone(), None)
            .with_clients(vec![own + 1]),
    );
    let _server = serve_view(&socket, view).unwrap();
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o666);
    match ask_view(
        &socket,
        &ViewRequest::Audit {
            from: None,
            last: 1,
        },
    )
    .await
    .unwrap()
    {
        ViewAnswer::Error { error } => assert!(error.contains("[audit]"), "{error}"),
        other => panic!("{other:?}"),
    }
}
