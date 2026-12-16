use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;

use credshim_core::switch::SwitchError;

use crate::doctor::{self, ProbeError};
use crate::live::Live;
use crate::proxy::ProxyBody;
use crate::status::ControlAnswer;

const SWITCHES_PATH: &str = "/switches";
const LOWER_PATH: &str = "/switches/off";
const CLIENT_HEADER: &str = "credshim-client";

pub(crate) fn is_switch_path(path: &str) -> bool {
    path == SWITCHES_PATH || path == LOWER_PATH
}

pub(crate) fn respond(req: &Request<Incoming>, live: &Live) -> Response<ProxyBody> {
    let board = live.switchboard();
    let (status, answer) = match (req.method(), req.uri().path()) {
        (&Method::GET, SWITCHES_PATH) => (
            StatusCode::OK,
            ControlAnswer::Switches {
                switches: board.list(),
            },
        ),
        (&Method::POST, LOWER_PATH) if from_a_page(req) => (
            StatusCode::FORBIDDEN,
            ControlAnswer::Error {
                error: format!(
                    "switches are turned off with `credshim disable`, which sends {CLIENT_HEADER}; requests from web pages are refused"
                ),
            },
        ),
        (&Method::POST, LOWER_PATH) => {
            let query = req.uri().query().unwrap_or_default();
            match LowerRequest::parse(query) {
                Err(error) => (StatusCode::BAD_REQUEST, ControlAnswer::Error { error }),
                Ok(request) => {
                    match board.lower(&request.name, request.duration, request.reason.as_deref()) {
                        Ok(switch) => (StatusCode::OK, ControlAnswer::Switch { switch }),
                        Err(err) => (
                            status_of(&err),
                            ControlAnswer::Error {
                                error: err.to_string(),
                            },
                        ),
                    }
                }
            }
        }
        _ => (
            StatusCode::METHOD_NOT_ALLOWED,
            ControlAnswer::Error {
                error: format!("use GET {SWITCHES_PATH} or POST {LOWER_PATH}"),
            },
        ),
    };
    let mut body = serde_json::to_string(&answer).unwrap_or_default();
    body.push('\n');
    let mut response = Response::new(Full::new(Bytes::from(body)).map_err(|n| match n {}).boxed());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn from_a_page<B>(req: &Request<B>) -> bool {
    let headers = req.headers();
    !headers.contains_key(CLIENT_HEADER)
        || headers.contains_key(header::ORIGIN)
        || headers.contains_key("sec-fetch-site")
}

fn status_of(err: &SwitchError) -> StatusCode {
    match err {
        SwitchError::Unknown(_) => StatusCode::NOT_FOUND,
        SwitchError::NeedsDuration { .. } | SwitchError::BadDuration { .. } => {
            StatusCode::BAD_REQUEST
        }
    }
}

struct LowerRequest {
    name: String,
    duration: Option<Duration>,
    reason: Option<String>,
}

impl LowerRequest {
    fn query(name: &str, for_secs: Option<u64>, reason: Option<&str>) -> String {
        let mut query = form_urlencoded::Serializer::new(String::new());
        query.append_pair("name", name);
        if let Some(secs) = for_secs {
            query.append_pair("for", &secs.to_string());
        }
        if let Some(reason) = reason {
            query.append_pair("reason", reason);
        }
        query.finish()
    }

    fn parse(query: &str) -> Result<Self, String> {
        let mut name = None;
        let mut duration = None;
        let mut reason = None;
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "name" => name = Some(value.into_owned()),
                "for" => {
                    let secs = value
                        .parse::<u64>()
                        .map_err(|_| "for must be a number of seconds".to_string())?;
                    duration = Some(Duration::from_secs(secs));
                }
                "reason" => reason = Some(value.into_owned()),
                _ => {}
            }
        }
        let name = name.ok_or_else(|| "name is missing".to_string())?;
        Ok(Self {
            name,
            duration,
            reason,
        })
    }
}

pub async fn fetch_switches(
    proxy: SocketAddr,
    ca_pem: &str,
    ca_label: &str,
    timeout: Duration,
) -> Result<Option<ControlAnswer>, ProbeError> {
    let answer = doctor::send(proxy, ca_pem, ca_label, SWITCHES_PATH, &[], timeout).await?;
    Ok(serde_json::from_slice(&answer.body).ok())
}

pub async fn lower_switch(
    proxy: SocketAddr,
    ca_pem: &str,
    ca_label: &str,
    name: &str,
    for_secs: Option<u64>,
    reason: Option<&str>,
    timeout: Duration,
) -> Result<Option<ControlAnswer>, ProbeError> {
    let path = format!(
        "{LOWER_PATH}?{}",
        LowerRequest::query(name, for_secs, reason)
    );
    let answer = doctor::send_with(
        Method::POST,
        proxy,
        ca_pem,
        ca_label,
        &path,
        &[(CLIENT_HEADER, "1")],
        timeout,
    )
    .await?;
    Ok(serde_json::from_slice(&answer.body).ok())
}
