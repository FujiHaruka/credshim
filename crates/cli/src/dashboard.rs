//! `credshim dashboard`: a page on 127.0.0.1 that shows what the view socket serves.
//!
//! Everything it shows, the developer user may read, and the one change it makes, turning a
//! switch off, anyone may make. So it needs no login. It still keeps other web pages and other
//! local accounts out: the link it prints carries a token that works once and is traded for a
//! cookie, requests must name 127.0.0.1 or localhost with its port in Host (no DNS rebinding),
//! and a change must come from its own origin.

use std::collections::HashSet;
use std::io::{BufRead, IsTerminal, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, bail};
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};

use credshim_mitm::{ViewAnswer, ViewRequest, ask_view};

use crate::handoff::Handoff;

pub const TOPIC: &str = "dashboard";
pub const SOCKET_VARIABLE: &str = "CREDSHIM_VIEW_SOCKET";
const MAX_BODY_BYTES: usize = 4096;
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const INDEX_HTML: &str = include_str!("dashboard/index.html");
const APP_JS: &str = include_str!("dashboard/app.js");
const APP_CSS: &str = include_str!("dashboard/app.css");

pub struct Options {
    pub socket: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub port: u16,
    pub open: bool,
}

/// The view socket to use: `--socket`, then `CREDSHIM_VIEW_SOCKET` (which `/etc/credshim/env`
/// sets), then `[view] socket` of the config.
pub fn socket(options: &Options) -> anyhow::Result<PathBuf> {
    view_socket(options.socket.as_deref(), options.config.as_deref())
}

pub fn view_socket(socket: Option<&Path>, config: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(socket) = socket {
        return Ok(socket.to_path_buf());
    }
    if config.is_none()
        && let Some(socket) = std::env::var_os(SOCKET_VARIABLE).filter(|value| !value.is_empty())
    {
        return Ok(PathBuf::from(socket));
    }
    let loaded = crate::config::load(config).with_context(|| {
        format!(
            "no view socket: {SOCKET_VARIABLE} is not set (load /etc/credshim/env) and no config names one (credshim docs {TOPIC})"
        )
    })?;
    loaded.config.view.socket.with_context(|| {
        format!(
            "no view socket: {SOCKET_VARIABLE} is not set (load /etc/credshim/env) and the config has no [view] socket (credshim docs {TOPIC})"
        )
    })
}

pub async fn run(options: Options) -> anyhow::Result<()> {
    let socket = socket(&options)?;
    match ask_view(&socket, &ViewRequest::Overview).await {
        Ok(ViewAnswer::Overview { .. }) => {}
        Ok(ViewAnswer::Error { error }) => bail!("the view socket refused: {error}"),
        Ok(_) => bail!("the view socket gave an unexpected answer"),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "could not use the view socket {}; is the proxy running with [view] socket, and is this uid in [view] client_uids? (credshim docs {TOPIC})",
                    socket.display()
                )
            });
        }
    }
    let listener =
        tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, options.port)))
            .await
            .with_context(|| format!("could not listen on 127.0.0.1:{}", options.port))?;
    let port = listener.local_addr()?.port();
    let server = Arc::new(Server::new(socket, port));
    let link = server.link()?;
    {
        let mut stdout = std::io::stdout();
        writeln!(
            stdout,
            "credshim dashboard: {link}\nThe link works once. Press Enter here for a new one; Ctrl-C stops the dashboard."
        )?;
        stdout.flush()?;
    }
    if options.open {
        open_browser(&link);
    }
    if std::io::stdin().is_terminal() {
        let server = server.clone();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                if line.is_err() {
                    break;
                }
                if let Ok(link) = server.link() {
                    let mut stdout = std::io::stdout();
                    let _ = writeln!(stdout, "credshim dashboard: {link}");
                    let _ = stdout.flush();
                }
            }
        });
    }
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let server = server.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req| {
                        let server = server.clone();
                        async move { Ok::<_, std::convert::Infallible>(server.handle(req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    Ok(())
}

fn open_browser(link: &str) {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let opened = std::process::Command::new(program)
        .arg(link)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if opened.is_err() {
        eprintln!(
            "credshim dashboard: could not start {program}; open the link above in a browser"
        );
    }
}

pub struct Server {
    socket: PathBuf,
    port: u16,
    tokens: Mutex<HashSet<String>>,
    sessions: Mutex<HashSet<String>>,
}

#[derive(Serialize)]
struct Commands {
    enable: String,
    reload: String,
    check: String,
}

#[derive(Deserialize)]
struct OffRequest {
    name: String,
    #[serde(default)]
    for_secs: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

type Body = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

impl Server {
    pub fn new(socket: PathBuf, port: u16) -> Self {
        Self {
            socket,
            port,
            tokens: Mutex::new(HashSet::new()),
            sessions: Mutex::new(HashSet::new()),
        }
    }

    /// A new link, with a token that works once.
    pub fn link(&self) -> anyhow::Result<String> {
        let token = random_hex()?;
        lock(&self.tokens).insert(token.clone());
        Ok(format!("http://127.0.0.1:{}/?token={token}", self.port))
    }

    fn cookie_name(&self) -> String {
        format!("credshim_dashboard_{}", self.port)
    }

    pub async fn handle<B>(&self, req: Request<B>) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let Some(origin) = self.own_origin(&req) else {
            return text(
                StatusCode::MISDIRECTED_REQUEST,
                "credshim dashboard answers only at 127.0.0.1 or localhost with its port\n",
            );
        };
        let path = req.uri().path().to_string();
        match (req.method(), path.as_str()) {
            (&Method::GET, "/app.js") => asset(APP_JS, "text/javascript; charset=utf-8"),
            (&Method::GET, "/app.css") => asset(APP_CSS, "text/css; charset=utf-8"),
            (&Method::GET, "/") => self.index(&req),
            (_, path) if path.starts_with("/api/") => {
                if !self.has_session(&req) {
                    return json(
                        StatusCode::UNAUTHORIZED,
                        &ViewAnswer::Error {
                            error: "this page has no session; open a new link from the terminal running `credshim dashboard`".to_string(),
                        },
                    );
                }
                self.api(req, &origin).await
            }
            _ => text(StatusCode::NOT_FOUND, "not found\n"),
        }
    }

    /// The origin the request was sent to, if Host names this dashboard.
    fn own_origin<B>(&self, req: &Request<B>) -> Option<String> {
        let host = req.headers().get(header::HOST)?.to_str().ok()?;
        ["127.0.0.1", "localhost"]
            .into_iter()
            .map(|name| format!("{name}:{}", self.port))
            .find(|allowed| allowed == host)
            .map(|host| format!("http://{host}"))
    }

    fn index<B>(&self, req: &Request<B>) -> Response<Body> {
        let token = req
            .uri()
            .query()
            .unwrap_or_default()
            .split('&')
            .find_map(|pair| pair.strip_prefix("token="));
        if let Some(token) = token {
            if !lock(&self.tokens).remove(token) {
                return used_link();
            }
            let Ok(session) = random_hex() else {
                return text(StatusCode::INTERNAL_SERVER_ERROR, "no randomness\n");
            };
            lock(&self.sessions).insert(session.clone());
            let mut response = text(StatusCode::SEE_OTHER, "");
            let headers = response.headers_mut();
            headers.insert(header::LOCATION, HeaderValue::from_static("/"));
            if let Ok(cookie) = HeaderValue::from_str(&format!(
                "{}={session}; HttpOnly; SameSite=Strict; Path=/",
                self.cookie_name()
            )) {
                headers.insert(header::SET_COOKIE, cookie);
            }
            return response;
        }
        if !self.has_session(req) {
            return used_link();
        }
        asset(INDEX_HTML, "text/html; charset=utf-8")
    }

    fn has_session<B>(&self, req: &Request<B>) -> bool {
        let name = self.cookie_name();
        let sessions = lock(&self.sessions);
        req.headers()
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .any(|(key, value)| key == name && sessions.contains(value))
    }

    async fn api<B>(&self, req: Request<B>, origin: &str) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let path = req.uri().path().to_string();
        let request = match (req.method(), path.as_str()) {
            (&Method::GET, "/api/overview") => ViewRequest::Overview,
            (&Method::GET, "/api/audit") => {
                let query = req.uri().query().unwrap_or_default();
                let number = |name: &str| {
                    query
                        .split('&')
                        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
                        .and_then(|value| value.parse::<u64>().ok())
                };
                ViewRequest::Audit {
                    from: number("from"),
                    last: number("last").map_or(500, |last| last as usize),
                }
            }
            (&Method::POST, "/api/off") => {
                if !same_origin(&req, origin) {
                    return json(
                        StatusCode::FORBIDDEN,
                        &ViewAnswer::Error {
                            error: "a change must come from the dashboard's own page".to_string(),
                        },
                    );
                }
                let body = match Limited::new(req.into_body(), MAX_BODY_BYTES)
                    .collect()
                    .await
                {
                    Ok(body) => body.to_bytes(),
                    Err(_) => {
                        return json(
                            StatusCode::BAD_REQUEST,
                            &ViewAnswer::Error {
                                error: format!(
                                    "the body must be JSON of at most {MAX_BODY_BYTES} bytes"
                                ),
                            },
                        );
                    }
                };
                match serde_json::from_slice::<OffRequest>(&body) {
                    Ok(off) => ViewRequest::Off {
                        name: off.name,
                        for_secs: off.for_secs,
                        reason: off.reason,
                    },
                    Err(err) => {
                        return json(
                            StatusCode::BAD_REQUEST,
                            &ViewAnswer::Error {
                                error: format!("the request is not valid: {err}"),
                            },
                        );
                    }
                }
            }
            _ => return text(StatusCode::NOT_FOUND, "not found\n"),
        };
        let overview = matches!(request, ViewRequest::Overview);
        match ask_view(&self.socket, &request).await {
            Ok(answer @ ViewAnswer::Error { .. }) => json(StatusCode::BAD_REQUEST, &answer),
            Ok(answer) if overview => {
                let mut value = serde_json::to_value(&answer).unwrap_or_default();
                value["commands"] = serde_json::to_value(commands()).unwrap_or_default();
                json(StatusCode::OK, &value)
            }
            Ok(answer) => json(StatusCode::OK, &answer),
            Err(err) => json(
                StatusCode::BAD_GATEWAY,
                &ViewAnswer::Error {
                    error: format!(
                        "could not reach the proxy through {}: {err}",
                        self.socket.display()
                    ),
                },
            ),
        }
    }
}

/// The commands the page hands to a person, as `credshim` would print them.
fn commands() -> Commands {
    let handoff = Handoff::current();
    Commands {
        enable: handoff.as_service(
            &format!(
                "enable {} --for 30m",
                credshim_mitm::guide::SWITCH_PLACEHOLDER
            ),
            None,
        ),
        reload: handoff.reload(),
        check: "credshim config check <draft.toml>".to_string(),
    }
}

fn same_origin<B>(req: &Request<B>, origin: &str) -> bool {
    let headers = req.headers();
    let origin_matches = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == origin);
    let site_ok = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .is_none_or(|value| value == "same-origin");
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"));
    origin_matches && site_ok && json
}

fn used_link() -> Response<Body> {
    text(
        StatusCode::UNAUTHORIZED,
        "This link was used already or is not valid.\nPress Enter in the terminal running `credshim dashboard` for a new link (credshim docs dashboard).\n",
    )
}

fn random_hex() -> anyhow::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| anyhow::anyhow!("no randomness: {err}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Response<Body> {
    let mut response = Response::new(Full::new(body).boxed());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

fn asset(body: &'static str, content_type: &'static str) -> Response<Body> {
    respond(
        StatusCode::OK,
        content_type,
        Bytes::from_static(body.as_bytes()),
    )
}

fn text(status: StatusCode, body: &'static str) -> Response<Body> {
    respond(
        status,
        "text/plain; charset=utf-8",
        Bytes::from_static(body.as_bytes()),
    )
}

fn json<T: Serialize>(status: StatusCode, value: &T) -> Response<Body> {
    let body = serde_json::to_vec(value).unwrap_or_default();
    respond(status, "application/json", Bytes::from(body))
}
