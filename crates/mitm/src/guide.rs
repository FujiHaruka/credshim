use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::{Response, StatusCode};

use credshim_aws::refusal::Format;
use credshim_core::OverLimit;

use crate::proxy::{ProxyBody, full};

pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("credshim-request-id");
pub const ERROR_HEADER: HeaderName = HeaderName::from_static("credshim-error");
pub const TROUBLESHOOTING: &str = "troubleshooting";
pub const AUDIT_LOG_TOPIC: &str = "configuration#audit-log-and-status";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    Deny,
    NotAllowed,
    Off,
    Limited,
    Misdirected,
    Error,
    Upstream,
    Rejected,
}

impl Topic {
    pub const ALL: [Topic; 8] = [
        Topic::Deny,
        Topic::NotAllowed,
        Topic::Off,
        Topic::Limited,
        Topic::Misdirected,
        Topic::Error,
        Topic::Upstream,
        Topic::Rejected,
    ];

    pub fn anchor(self) -> &'static str {
        match self {
            Topic::Deny => "deny",
            Topic::NotAllowed => "not_allowed",
            Topic::Off => "off",
            Topic::Limited => "limited",
            Topic::Misdirected => "misdirected",
            Topic::Error => "error",
            Topic::Upstream => "upstream",
            Topic::Rejected => "rejected",
        }
    }

    pub fn docs_command(self) -> String {
        format!("credshim docs {TROUBLESHOOTING}#{}", self.anchor())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestId(String);

impl RequestId {
    pub(crate) fn new() -> Self {
        let mut raw = [0u8; 6];
        getrandom::fill(&mut raw).expect("the OS random number generator is unavailable");
        Self(raw.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Details {
    #[default]
    NoAuditLog,
    Command(String),
}

pub const SWITCH_PLACEHOLDER: &str = "{switch}";

#[derive(Clone, Debug, Default)]
pub struct Guide {
    details: Details,
    enable: Option<String>,
    sso_requests: bool,
}

impl Guide {
    pub fn new(details: Details) -> Self {
        Self {
            details,
            enable: None,
            sso_requests: false,
        }
    }

    pub fn with_sso_requests(mut self) -> Self {
        self.sso_requests = true;
        self
    }

    pub(crate) fn credential_failure(&self, err: &credshim_aws::CredentialError) -> String {
        match err {
            credshim_aws::CredentialError::LoginRequired(session) if self.sso_requests => format!(
                "{err}, or ask for one from here with `credshim aws sso request {session} --wait`: a person allows it on their phone from the ntfy notification"
            ),
            _ => err.to_string(),
        }
    }

    pub fn with_enable(mut self, template: String) -> Self {
        self.enable = Some(template);
        self
    }

    pub(crate) fn switched_off(&self, kind: &str, rule: &str, switch: &str) -> String {
        let named = if rule == switch {
            format!("{kind} \"{rule}\" is switched off")
        } else {
            format!("{kind} \"{rule}\" is switched off (switch \"{switch}\")")
        };
        match &self.enable {
            Some(template) => format!(
                "{named}; if the task needs it, ask the person to run: {}",
                template.replace(SWITCH_PLACEHOLDER, switch)
            ),
            None => format!("{named}; if the task needs it, ask the person to turn it on"),
        }
    }

    pub(crate) fn finish(
        &self,
        id: Option<&RequestId>,
        mut response: Response<ProxyBody>,
    ) -> Response<ProxyBody> {
        if let Some(value) = id.and_then(|id| HeaderValue::from_str(id.as_str()).ok()) {
            response.headers_mut().insert(REQUEST_ID_HEADER, value);
        }
        let Some(refusal) = response.extensions_mut().remove::<Refusal>() else {
            return response;
        };
        let (mut parts, _) = response.into_parts();
        let details = self.details_line(id);
        let docs = refusal.topic.docs_command();
        let body = match refusal.aws {
            Some(aws) => {
                let message = format!(
                    "credshim: {} (details: {details}; docs: {docs})",
                    refusal.why
                );
                let (rendered, body) = aws
                    .format
                    .render(parts.status, aws.code, &message)
                    .into_parts();
                parts.headers.extend(rendered.headers);
                body
            }
            None => {
                parts.headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                Bytes::from(format!(
                    "credshim: {}\ndetails: {details}\ndocs: {docs}\n",
                    refusal.why
                ))
            }
        };
        parts.headers.insert(
            ERROR_HEADER,
            HeaderValue::from_static(refusal.topic.anchor()),
        );
        Response::from_parts(parts, full(body))
    }

    fn details_line(&self, id: Option<&RequestId>) -> String {
        match (&self.details, id) {
            (Details::Command(command), Some(id)) => format!("{command} {id}"),
            (Details::Command(_), None) => {
                "this request is not in the audit log; the proxy's own log has the reason".into()
            }
            (Details::NoAuditLog, _) => format!(
                "no audit log is configured, so only the proxy's own log has the reason (credshim docs {AUDIT_LOG_TOPIC})"
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Refusal {
    topic: Topic,
    why: String,
    aws: Option<AwsRefusal>,
}

impl Refusal {
    pub(crate) fn why(&self) -> &str {
        &self.why
    }
}

#[derive(Clone, Copy, Debug)]
struct AwsRefusal {
    format: Format,
    code: &'static str,
}

pub(crate) fn refuse(
    status: StatusCode,
    topic: Topic,
    why: impl Into<String>,
) -> Response<ProxyBody> {
    refusal(
        status,
        Refusal {
            topic,
            why: why.into(),
            aws: None,
        },
    )
}

pub(crate) fn refuse_aws(
    status: StatusCode,
    topic: Topic,
    why: impl Into<String>,
    format: Format,
    code: &'static str,
) -> Response<ProxyBody> {
    refusal(
        status,
        Refusal {
            topic,
            why: why.into(),
            aws: Some(AwsRefusal { format, code }),
        },
    )
}

fn refusal(status: StatusCode, refusal: Refusal) -> Response<ProxyBody> {
    let mut response = Response::new(full(Bytes::new()));
    *response.status_mut() = status;
    response.extensions_mut().insert(refusal);
    response
}

pub(crate) fn over_limit(
    over: &OverLimit,
    aws: Option<(Format, &'static str)>,
) -> Response<ProxyBody> {
    let kind = if aws.is_some() { "AWS rule" } else { "rule" };
    let wait = match over.retry_after {
        Some(after) => format!("retry in {}s", retry_secs(after)),
        None => "retry when one of its requests finishes".to_string(),
    };
    let why = format!(
        "{kind} \"{}\" is over its {} limit; {wait}",
        over.rule, over.limit
    );
    let mut response = match aws {
        Some((format, code)) => refuse_aws(
            StatusCode::TOO_MANY_REQUESTS,
            Topic::Limited,
            why,
            format,
            code,
        ),
        None => refuse(StatusCode::TOO_MANY_REQUESTS, Topic::Limited, why),
    };
    if let Some(after) = over.retry_after {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_secs(after)));
    }
    response
}

fn retry_secs(after: Duration) -> u64 {
    after.as_secs() + u64::from(after.subsec_nanos() > 0)
}

pub(crate) fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut text = err.to_string();
    for source in std::iter::successors(err.source(), |err| err.source()) {
        let source = source.to_string();
        if !text.contains(&source) {
            text.push_str(": ");
            text.push_str(&source);
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_sso_login_names_the_request_command_only_when_requests_are_taken() {
        let err = credshim_aws::CredentialError::LoginRequired("work".into());
        let plain = Guide::new(Details::NoAuditLog).credential_failure(&err);
        assert!(plain.contains("credshim aws sso login work"), "{plain}");
        assert!(!plain.contains("sso request"), "{plain}");

        let asking = Guide::new(Details::NoAuditLog)
            .with_sso_requests()
            .credential_failure(&err);
        assert!(asking.contains("credshim aws sso login work"), "{asking}");
        assert!(
            asking.contains("`credshim aws sso request work --wait`"),
            "{asking}"
        );
    }
}
