use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use http::header::{self, HeaderValue};
use http::uri::{Authority, PathAndQuery};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::LazyConfigAcceptor;

use credshim_aws::refusal::Format;
use credshim_aws::{AssumeAnswer, Aws, CredentialError, Decision, Reason};
use credshim_core::{
    BodyVerdict, Destination, InjectError, Injector, MAX_SIGN_IN_BODY, Permit, Verdict,
};
use credshim_oauth::{Exchange, OAuth};

use crate::audit::{self, AwsLabels, Outcome};
use crate::ca::CertificateAuthority;
use crate::guide::{Topic, error_chain, over_limit, refuse, refuse_aws};
use crate::live::Live;
use crate::proxy::{ProxyBody, full, strip_hop_by_hop};
use crate::relay::relay;
use crate::scrub::{self, ScrubBody};
use crate::upstream::{ALPN_H2, ConnectError, TargetConnector, Upstream};

const HTTPS_PORT: u16 = 443;
const BUFFER_WAIT: Duration = Duration::from_secs(30);
const BUFFER_BUDGET_BODIES: usize = 4;

pub(crate) fn aws_buffer_budget(aws: Option<&Aws>) -> Arc<Semaphore> {
    let kib = aws.map_or(0, |aws| BUFFER_BUDGET_BODIES * (aws.max_body() / 1024 + 1));
    Arc::new(Semaphore::new(kib.min(Semaphore::MAX_PERMITS)))
}

#[derive(Clone)]
pub struct Intercept {
    ca: Arc<CertificateAuthority>,
    hosts: HashSet<String>,
    domains: Vec<String>,
}

impl std::fmt::Debug for Intercept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Intercept")
            .field("hosts", &self.hosts)
            .field("domains", &self.domains)
            .finish_non_exhaustive()
    }
}

impl Intercept {
    pub fn new<I, S>(ca: Arc<CertificateAuthority>, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self {
            ca,
            hosts: hosts
                .into_iter()
                .map(|host| host.as_ref().to_ascii_lowercase())
                .collect(),
            domains: Vec::new(),
        }
    }

    pub fn with_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.domains = domains
            .into_iter()
            .map(|domain| format!(".{}", domain.as_ref().to_ascii_lowercase()))
            .collect();
        self
    }

    pub(crate) fn ca(&self) -> Arc<CertificateAuthority> {
        self.ca.clone()
    }

    pub(crate) fn covers(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.hosts.contains(&host)
            || (self
                .domains
                .iter()
                .any(|domain| host.len() > domain.len() && host.ends_with(domain.as_str()))
                && !credshim_aws::is_passthrough_host(&host))
    }
}

#[derive(Debug)]
pub struct VerifiedTarget {
    host: String,
    port: u16,
}

impl VerifiedTarget {
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == HTTPS_PORT {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    fn destination(&self) -> Destination<'_> {
        Destination {
            host: &self.host,
            port: self.port,
        }
    }

    fn matches(&self, authority: &Authority) -> bool {
        let host = authority.host();
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .trim_end_matches('.');
        host.eq_ignore_ascii_case(&self.host)
            && authority.port_u16().unwrap_or(HTTPS_PORT) == self.port
    }
}

#[derive(Debug, thiserror::Error)]
enum SendError {
    #[error("request URI could not be rebuilt for the upstream")]
    BadUri,
    #[error(transparent)]
    Client(#[from] hyper_util::client::legacy::Error),
}

#[derive(Debug, thiserror::Error)]
enum UpgradeError {
    #[error(transparent)]
    Connect(#[from] ConnectError),
    #[error("upstream HTTP/1.1 exchange failed: {0}")]
    Http(#[from] hyper::Error),
}

fn inject(
    target: &VerifiedTarget,
    ingress: Ingress,
    injector: &Injector,
    parts: &mut http::request::Parts,
) -> Result<Verdict, InjectError> {
    match ingress {
        Ingress::Connect => injector.apply(target.destination(), parts),
        Ingress::BaseUrl => injector.apply_without_attaching(target.destination(), parts),
    }
}

pub(crate) struct Services {
    pub(crate) injector: Arc<Injector>,
    pub(crate) oauth: Option<Arc<OAuth>>,
    pub(crate) aws: Option<Arc<Aws>>,
    pub(crate) aws_buffers: Arc<Semaphore>,
    pub(crate) scrub: bool,
}

pub(crate) struct Session {
    target: VerifiedTarget,
    live: Live,
    ingress: Ingress,
    connector: TargetConnector,
    client: Client<TargetConnector, ProxyBody>,
    idle_timeout: Duration,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Ingress {
    Connect,
    BaseUrl,
}

impl Ingress {
    fn name(self) -> &'static str {
        match self {
            Ingress::Connect => "connect",
            Ingress::BaseUrl => "base_url",
        }
    }
}

impl Session {
    pub(crate) async fn open(
        upstream: Upstream,
        live: Live,
        ingress: Ingress,
        host: String,
        port: u16,
        connect_timeout: Duration,
        idle_timeout: Duration,
    ) -> Result<Self, ConnectError> {
        let connector = TargetConnector::open(upstream, &host, port, connect_timeout).await?;
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(idle_timeout)
            .build(connector.clone());
        Ok(Self {
            target: VerifiedTarget { host, port },
            live,
            idle_timeout,
            ingress,
            connector,
            client,
        })
    }

    pub(crate) fn serve(
        self,
        on_upgrade: OnUpgrade,
        ca: Arc<CertificateAuthority>,
        handshake_timeout: Duration,
    ) {
        tokio::spawn(async move {
            let host = self.target.host.clone();
            let port = self.target.port;
            let stats = self.live.stats().clone();
            let reason =
                match tokio::time::timeout(handshake_timeout, self.accept(on_upgrade, &ca)).await {
                    Ok(Ok(())) => return,
                    Ok(Err(reason)) => {
                        tracing::warn!(%host, port, %reason, "MITM session rejected");
                        reason
                    }
                    Err(_) => {
                        tracing::warn!(%host, port, "downstream TLS handshake timed out");
                        "downstream TLS handshake timed out".to_string()
                    }
                };
            audit::record_unanswered(
                &audit::connect_entry("https", &host, port),
                &Outcome::Rejected,
                StatusCode::OK,
                Some(&reason),
                &stats,
            );
        });
    }

    async fn accept(self, on_upgrade: OnUpgrade, ca: &CertificateAuthority) -> Result<(), String> {
        let upgraded = on_upgrade.await.map_err(|e| e.to_string())?;
        let start =
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), TokioIo::new(upgraded))
                .await
                .map_err(|e| format!("downstream TLS failed: {e}"))?;
        let sni_matches = start
            .client_hello()
            .server_name()
            .is_some_and(|sni| sni.eq_ignore_ascii_case(&self.target.host));
        if !sni_matches {
            return Err("TLS SNI does not match the CONNECT host".to_string());
        }
        let config = ca
            .server_config(&self.target.host)
            .map_err(|e| e.to_string())?;
        let tls = start
            .into_stream(config)
            .await
            .map_err(|e| format!("downstream TLS failed: {e}"))?;
        let h2 = tls.get_ref().1.alpn_protocol() == Some(ALPN_H2);
        tracing::debug!(
            host = %self.target.host,
            port = self.target.port,
            protocol = if h2 { "h2" } else { "http/1.1" },
            "MITM session established"
        );
        tokio::spawn(self.serve_connection(TokioIo::new(tls), h2));
        Ok(())
    }

    async fn serve_connection<S>(self, io: TokioIo<S>, h2: bool)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let session = Arc::new(self);
        let host = session.target.host.clone();
        let service = service_fn(move |req| {
            let session = session.clone();
            async move { Ok::<_, Infallible>(session.handle(req).await) }
        });
        let result = if h2 {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .serve_connection(io, service)
                .await
        } else {
            hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .serve_connection(io, service)
                .with_upgrades()
                .await
        };
        if let Err(err) = result {
            tracing::debug!(%host, error = %err, "MITM connection ended with error");
        }
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<ProxyBody> {
        let (parts, body) = req.into_parts();
        if !self.addressed_to_target(&parts) {
            tracing::warn!(
                host = %self.target.host,
                port = self.target.port,
                method = %parts.method,
                "request inside CONNECT tunnel names a different host"
            );
            let response = refuse(
                StatusCode::MISDIRECTED_REQUEST,
                Topic::Misdirected,
                format!(
                    "the request names a host other than {}, the one this connection was opened to",
                    self.target.authority()
                ),
            );
            return self.audit(
                &parts.method,
                parts.uri.path(),
                &Outcome::Misdirected,
                None,
                response,
            );
        }
        self.respond(parts, body).await
    }

    pub(crate) async fn respond(
        &self,
        parts: http::request::Parts,
        body: Incoming,
    ) -> Response<ProxyBody> {
        let method = parts.method.clone();
        let path = parts.uri.path().to_string();
        let routing = self.live.current();
        let Relayed {
            outcome,
            response,
            aws,
        } = self.relay(&routing.services, parts, body).await;
        self.audit(&method, &path, &outcome, aws.as_ref(), response)
    }

    fn audit(
        &self,
        method: &Method,
        path: &str,
        outcome: &Outcome,
        aws: Option<&AwsLabels>,
        response: Response<ProxyBody>,
    ) -> Response<ProxyBody> {
        let entry = audit::Entry {
            ingress: self.ingress.name(),
            scheme: "https",
            host: &self.target.host,
            port: self.target.port,
            method,
            path,
        };
        audit::record(&entry, aws, outcome, response, &self.live)
    }

    async fn relay(
        &self,
        services: &Services,
        mut parts: http::request::Parts,
        body: Incoming,
    ) -> Relayed {
        let target = &self.target;
        tracing::debug!(
            method = %parts.method,
            host = %target.host,
            port = target.port,
            path = parts.uri.path(),
            "intercepted request"
        );
        let exchange = services
            .oauth
            .as_deref()
            .and_then(|oauth| oauth.exchange(&target.host, target.port, &parts));
        if let Some(exchange) = &exchange {
            let switch = exchange.switch();
            if !services.injector.is_on(&switch) {
                let rule = format!("oauth.{}", exchange.provider());
                tracing::warn!(%rule, host = %target.host, port = target.port, "OAuth token endpoint refused: the provider is switched off");
                let why = self.live.guide().switched_off(
                    "OAuth provider",
                    exchange.provider(),
                    &switch.name,
                );
                let response = refuse(StatusCode::FORBIDDEN, Topic::Off, why);
                return Relayed::new(Outcome::Off(rule), response, None);
            }
        }
        let mut permit = None;
        let outcome = match inject(target, self.ingress, &services.injector, &mut parts) {
            Ok(Verdict::Pass) => Outcome::Pass,
            Ok(Verdict::Injected(rules)) => match services.injector.admit(&rules) {
                Ok(held) => {
                    permit = Some(held);
                    Outcome::Injected(rules)
                }
                Err(over) => {
                    tracing::warn!(
                        rule = %over.rule,
                        limit = over.limit,
                        host = %target.host,
                        port = target.port,
                        "request exceeds a rule's limits"
                    );
                    let response = over_limit(&over, None);
                    return Relayed::new(Outcome::Limited(over.rule), response, None);
                }
            },
            Ok(Verdict::NotAllowed(rule)) => {
                tracing::warn!(
                    %rule,
                    host = %target.host,
                    port = target.port,
                    method = %parts.method,
                    path = parts.uri.path(),
                    "method or path is not in the rule's allow list"
                );
                let response = refuse(
                    StatusCode::FORBIDDEN,
                    Topic::NotAllowed,
                    format!(
                        "{} {} is outside the allow_methods or allow_paths of rule \"{rule}\"",
                        parts.method,
                        parts.uri.path()
                    ),
                );
                return Relayed::new(Outcome::NotAllowed(rule), response, None);
            }
            Ok(Verdict::Off { rule, switch }) => {
                tracing::warn!(
                    %rule,
                    host = %target.host,
                    port = target.port,
                    "dummy credential of a rule that is switched off"
                );
                let why = self.live.guide().switched_off("rule", &rule, &switch);
                let response = refuse(StatusCode::FORBIDDEN, Topic::Off, why);
                return Relayed::new(Outcome::Off(rule), response, None);
            }
            Ok(Verdict::Denied(rule)) => {
                tracing::warn!(
                    %rule,
                    host = %target.host,
                    port = target.port,
                    "dummy credential sent to a destination its rule is not bound to"
                );
                let response = refuse(
                    StatusCode::FORBIDDEN,
                    Topic::Deny,
                    format!(
                        "the dummy of rule \"{rule}\" was sent to {}, which is not that rule's destination",
                        target.authority()
                    ),
                );
                return Relayed::new(Outcome::Denied(rule), response, None);
            }
            Err(err) => {
                tracing::error!(rule = %err.rule, "credential injection failed");
                let response = refuse(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Topic::Error,
                    format!(
                        "the secret of rule \"{}\" could not be put into the request (is it registered and non-empty?)",
                        err.rule
                    ),
                );
                return Relayed::new(Outcome::Failed(err.rule), response, None);
            }
        };
        if let Some(exchange) = exchange {
            let (outcome, response) = self.exchange(services, exchange, parts, body).await;
            return Relayed::new(outcome, response, None);
        }
        let (outcome, body, sign_in_permit) = match self
            .through_sign_in(services, &mut parts, body, outcome)
            .await
        {
            Ok(forward) => forward,
            Err(refused) => return *refused,
        };
        if services.scrub {
            parts.headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }
        let (outcome, body, aws, aws_permit) = match &services.aws {
            Some(aws) => match self
                .through_aws(services, aws, &mut parts, body, outcome)
                .await
            {
                Ok(forward) => forward,
                Err(refused) => return *refused,
            },
            None => (outcome, body, None, None),
        };
        let method = parts.method.clone();
        let response = match websocket_upgrade(&parts) {
            Some(protocol) => self.upgrade(parts, body, protocol).await,
            None => self.forward(parts, body).await,
        };
        let response = self.scrubbed(services, &method, response);
        let response = match (permit, aws_permit, sign_in_permit) {
            (None, None, None) => response,
            held => response.map(|body| Holding { body, _guard: held }.boxed()),
        };
        Relayed::new(outcome, response, aws)
    }

    async fn through_sign_in(
        &self,
        services: &Services,
        parts: &mut http::request::Parts,
        body: Incoming,
        outcome: Outcome,
    ) -> Result<(Outcome, ProxyBody, Option<Permit>), Box<Relayed>> {
        let target = &self.target;
        let injector = &services.injector;
        let Some(rule) = injector
            .sign_in_rule(target.destination(), parts)
            .map(str::to_string)
        else {
            return Ok((outcome, body.boxed(), None));
        };
        let too_large = || {
            tracing::warn!(%rule, host = %target.host, limit = MAX_SIGN_IN_BODY, "sign-in request body exceeds the limit");
            Box::new(Relayed::new(
                Outcome::Denied(rule.clone()),
                refuse(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Topic::Deny,
                    format!(
                        "the body of a sign-in request for rule \"{rule}\" is larger than {MAX_SIGN_IN_BODY} bytes"
                    ),
                ),
                None,
            ))
        };
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());
        if declared.is_some_and(|declared| declared > MAX_SIGN_IN_BODY) {
            return Err(too_large());
        }
        let sent = match Limited::new(body, MAX_SIGN_IN_BODY).collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(err) if err.downcast_ref::<LengthLimitError>().is_some() => {
                return Err(too_large());
            }
            Err(err) => {
                tracing::debug!(host = %target.host, error = %err, "could not read the sign-in request body");
                return Err(Box::new(Relayed::new(
                    Outcome::Rejected,
                    refuse(
                        StatusCode::BAD_REQUEST,
                        Topic::Rejected,
                        format!("could not read the sign-in request body: {err}"),
                    ),
                    None,
                )));
            }
        };
        let verdict = injector.apply_to_body(target.destination(), parts, &sent);
        let (outcome, forwarded, permit) = match verdict {
            Ok(BodyVerdict::Untouched) => (outcome, sent, None),
            Ok(BodyVerdict::Replaced { rules, body }) => {
                let permit = match injector.admit(&rules) {
                    Ok(permit) => permit,
                    Err(over) => {
                        tracing::warn!(rule = %over.rule, limit = over.limit, host = %target.host, port = target.port, "request exceeds a rule's limits");
                        let response = over_limit(&over, None);
                        return Err(Box::new(Relayed::new(
                            Outcome::Limited(over.rule),
                            response,
                            None,
                        )));
                    }
                };
                let outcome = match outcome {
                    Outcome::Injected(mut applied) => {
                        for rule in rules {
                            if !applied.contains(&rule) {
                                applied.push(rule);
                            }
                        }
                        Outcome::Injected(applied)
                    }
                    _ => Outcome::Injected(rules),
                };
                (outcome, bytes::Bytes::copy_from_slice(&body), Some(permit))
            }
            Ok(BodyVerdict::Misplaced(rule)) => {
                tracing::warn!(%rule, host = %target.host, port = target.port, "dummy of a sign-in rule is outside its field");
                let response = refuse(
                    StatusCode::FORBIDDEN,
                    Topic::Deny,
                    format!(
                        "the dummy of rule \"{rule}\" must be the whole value of the rule's sign-in field, once, and appear nowhere else in the body"
                    ),
                );
                return Err(Box::new(Relayed::new(
                    Outcome::Denied(rule),
                    response,
                    None,
                )));
            }
            Ok(BodyVerdict::Off { rule, switch }) => {
                tracing::warn!(%rule, host = %target.host, port = target.port, "dummy credential of a rule that is switched off");
                let why = self.live.guide().switched_off("rule", &rule, &switch);
                let response = refuse(StatusCode::FORBIDDEN, Topic::Off, why);
                return Err(Box::new(Relayed::new(Outcome::Off(rule), response, None)));
            }
            Ok(BodyVerdict::NotAllowed(rule)) => {
                tracing::warn!(%rule, host = %target.host, port = target.port, method = %parts.method, path = parts.uri.path(), "sign-in request is outside the rule's allow list or overrides its method");
                let response = refuse(
                    StatusCode::FORBIDDEN,
                    Topic::NotAllowed,
                    format!(
                        "{} {} is outside the allow_methods or allow_paths of rule \"{rule}\", or asks for another method",
                        parts.method,
                        parts.uri.path()
                    ),
                );
                return Err(Box::new(Relayed::new(
                    Outcome::NotAllowed(rule),
                    response,
                    None,
                )));
            }
            Err(err) => {
                tracing::error!(rule = %err.rule, "credential injection failed");
                let response = refuse(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Topic::Error,
                    format!(
                        "the secret of rule \"{}\" could not be put into the request (is it registered and non-empty?)",
                        err.rule
                    ),
                );
                return Err(Box::new(Relayed::new(
                    Outcome::Failed(err.rule),
                    response,
                    None,
                )));
            }
        };
        parts.headers.remove(header::TRANSFER_ENCODING);
        parts
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(forwarded.len()));
        Ok((outcome, full(forwarded), permit))
    }

    async fn reserve_buffer(
        &self,
        services: &Services,
        aws: &Aws,
        parts: &http::request::Parts,
    ) -> Option<OwnedSemaphorePermit> {
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(usize::MAX);
        let kib = u32::try_from(declared.min(aws.max_body()) / 1024 + 1).ok()?;
        tokio::time::timeout(
            BUFFER_WAIT,
            services.aws_buffers.clone().acquire_many_owned(kib),
        )
        .await
        .ok()?
        .ok()
    }

    async fn through_aws(
        &self,
        services: &Services,
        aws: &Aws,
        parts: &mut http::request::Parts,
        body: ProxyBody,
        outcome: Outcome,
    ) -> Result<(Outcome, ProxyBody, Option<AwsLabels>, Option<Permit>), Box<Relayed>> {
        let target = &self.target;
        let rule_in = |parts: &http::request::Parts| aws.first_dummy_in(parts).map(str::to_string);
        let refuse_as_aws = |parts: &http::request::Parts,
                             service: Option<&str>,
                             status: StatusCode,
                             topic: Topic,
                             why: String,
                             code: &'static str| {
            refuse_aws(status, topic, why, Format::of(parts, service), code)
        };
        let (buffered, body) = if aws.needs_body(&target.host, parts) {
            let Some(budget) = self.reserve_buffer(services, aws, parts).await else {
                return Err(Box::new(Relayed::new(
                    Outcome::Rejected,
                    refuse_as_aws(
                        parts,
                        None,
                        StatusCode::SERVICE_UNAVAILABLE,
                        Topic::Rejected,
                        Reason::BufferBusy.describe().to_string(),
                        "CredShimBusy",
                    ),
                    Some(AwsLabels::reason(Reason::BufferBusy)),
                )));
            };
            match Limited::new(body, aws.max_body()).collect().await {
                Ok(collected) => {
                    let bytes = collected.to_bytes();
                    let body = Holding {
                        body: full(bytes.clone()),
                        _guard: budget,
                    };
                    (Some(bytes), body.boxed())
                }
                Err(err) if err.downcast_ref::<LengthLimitError>().is_some() => {
                    tracing::warn!(host = %target.host, limit = aws.max_body(), "AWS request body exceeds the limit");
                    let outcome = rule_in(parts).map_or(Outcome::Blocked, Outcome::Denied);
                    return Err(Box::new(Relayed::new(
                        outcome,
                        refuse_as_aws(
                            parts,
                            None,
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Topic::Deny,
                            format!(
                                "{} ({} bytes)",
                                Reason::BodyTooLarge.describe(),
                                aws.max_body()
                            ),
                            "CredShimBodyTooLarge",
                        ),
                        Some(AwsLabels::reason(Reason::BodyTooLarge)),
                    )));
                }
                Err(err) => {
                    tracing::debug!(host = %target.host, error = %err, "could not read the AWS request body");
                    return Err(Box::new(Relayed::new(
                        Outcome::Rejected,
                        refuse(
                            StatusCode::BAD_REQUEST,
                            Topic::Rejected,
                            format!("could not read the AWS request body: {err}"),
                        ),
                        None,
                    )));
                }
            }
        } else {
            (None, body)
        };
        let aws_host = credshim_aws::is_aws_host(&target.host);
        match aws.decide(&target.host, parts, buffered.as_deref()) {
            Decision::Pass(labels) => {
                let labels = aws_host.then(|| AwsLabels::new(&labels, None));
                Ok((outcome, body, labels, None))
            }
            Decision::Deny(denial) => {
                let rule = denial.rule.map(|rule| rule.name().to_string());
                tracing::warn!(
                    rule = rule.as_deref().unwrap_or_default(),
                    host = %target.host,
                    port = target.port,
                    reason = denial.reason.name(),
                    "AWS request refused"
                );
                let labels = Some(AwsLabels::new(&denial.labels, Some(denial.reason)));
                let service = denial
                    .labels
                    .scope
                    .as_ref()
                    .map(|scope| scope.service.as_str());
                if denial.reason == Reason::SwitchedOff {
                    let (rule, switch) = denial
                        .rule
                        .map(|rule| {
                            let switch = aws.off_switch(rule).unwrap_or(rule.switch());
                            (rule.name().to_string(), switch.name.clone())
                        })
                        .unwrap_or_default();
                    let why = self.live.guide().switched_off("AWS rule", &rule, &switch);
                    let response = refuse_as_aws(
                        parts,
                        service,
                        StatusCode::FORBIDDEN,
                        Topic::Off,
                        why,
                        "CredShimRuleSwitchedOff",
                    );
                    return Err(Box::new(Relayed::new(Outcome::Off(rule), response, labels)));
                }
                if denial.reason == Reason::OperationNotAllowed {
                    let rule = rule.unwrap_or_default();
                    let operation = qualified_operation(&denial.labels).unwrap_or_else(|| {
                        "this operation (it could not be identified)".to_string()
                    });
                    let response = refuse_as_aws(
                        parts,
                        service,
                        StatusCode::FORBIDDEN,
                        Topic::NotAllowed,
                        format!("{operation} is not in the operations of AWS rule {rule}"),
                        "CredShimOperationNotAllowed",
                    );
                    return Err(Box::new(Relayed::new(
                        Outcome::NotAllowed(rule),
                        response,
                        labels,
                    )));
                }
                let code = match denial.reason {
                    Reason::BadAuthorization | Reason::BadPayloadHash | Reason::SignedChunks => {
                        StatusCode::BAD_REQUEST
                    }
                    _ => StatusCode::FORBIDDEN,
                };
                let why = match &rule {
                    Some(rule) => format!(
                        "AWS rule {rule}: {}{}",
                        denial.reason.describe(),
                        sent_request(&denial.labels)
                    ),
                    None => denial.reason.describe().to_string(),
                };
                let response = refuse_as_aws(
                    parts,
                    service,
                    code,
                    Topic::Deny,
                    why,
                    "CredShimRequestRefused",
                );
                Err(Box::new(Relayed::new(
                    rule.map_or(Outcome::Blocked, Outcome::Denied),
                    response,
                    labels,
                )))
            }
            Decision::Assume(answer) => Err(Box::new(
                self.answer_assume_role(services, aws, parts, answer).await,
            )),
            Decision::Resign(plan) => {
                let rule = plan.rule.name().to_string();
                let labels = AwsLabels::new(&plan.labels, None);
                let permit = match aws.admit(plan.rule) {
                    Ok(permit) => permit,
                    Err(over) => {
                        tracing::warn!(%rule, limit = over.limit, host = %target.host, "AWS request exceeds the rule's limits");
                        let format = Format::of(parts, Some(plan.auth.scope.service.as_str()));
                        let response = over_limit(&over, Some((format, "CredShimLimitExceeded")));
                        return Err(Box::new(Relayed::new(
                            Outcome::Limited(rule),
                            response,
                            Some(AwsLabels::new(&plan.labels, Some(Reason::Limited))),
                        )));
                    }
                };
                let credentials = match aws.credentials(plan.rule).await {
                    Ok(credentials) => credentials,
                    Err(err) => {
                        tracing::warn!(%rule, host = %target.host, error = %err, "no usable AWS credentials for the request");
                        let (reason, code, outcome) = credential_failure(&err, rule);
                        let response = refuse_as_aws(
                            parts,
                            Some(plan.auth.scope.service.as_str()),
                            code,
                            Topic::Error,
                            self.live.guide().credential_failure(&err),
                            refusal_code(reason),
                        );
                        return Err(Box::new(Relayed::new(
                            outcome,
                            response,
                            Some(AwsLabels::new(&plan.labels, Some(reason))),
                        )));
                    }
                };
                let signed = credshim_aws::resign(
                    &plan,
                    &credentials,
                    parts,
                    &target.authority(),
                    buffered.as_deref().unwrap_or_default(),
                );
                match signed {
                    Ok(()) => Ok((Outcome::Resigned(rule), body, Some(labels), Some(permit))),
                    Err(err) => {
                        tracing::warn!(%rule, host = %target.host, error = %err, "AWS request could not be re-signed");
                        let code = match err {
                            credshim_aws::ResignError::Auth(_)
                            | credshim_aws::ResignError::HeaderValue => StatusCode::BAD_REQUEST,
                            _ => StatusCode::INTERNAL_SERVER_ERROR,
                        };
                        let response = refuse_as_aws(
                            parts,
                            Some(plan.auth.scope.service.as_str()),
                            code,
                            Topic::Error,
                            format!("AWS rule {rule}: the request could not be re-signed: {err}"),
                            "CredShimResignFailed",
                        );
                        Err(Box::new(Relayed::new(
                            Outcome::Failed(rule),
                            response,
                            Some(labels),
                        )))
                    }
                }
            }
        }
    }

    async fn answer_assume_role(
        &self,
        services: &Services,
        aws: &Aws,
        parts: &http::request::Parts,
        answer: AssumeAnswer<'_>,
    ) -> Relayed {
        let target = &self.target;
        let source = answer.source.name().to_string();
        let rule = answer.rule.name().to_string();
        let service = answer
            .labels
            .scope
            .as_ref()
            .map(|scope| scope.service.as_str());
        let _permit = match aws.admit(answer.source) {
            Ok(permit) => permit,
            Err(over) => {
                tracing::warn!(rule = %source, limit = over.limit, host = %target.host, "AssumeRole exceeds the source rule's limits");
                let format = Format::of(parts, service);
                return Relayed::new(
                    Outcome::Limited(source),
                    over_limit(&over, Some((format, "CredShimLimitExceeded"))),
                    Some(AwsLabels::new(&answer.labels, Some(Reason::Limited))),
                );
            }
        };
        match aws.assumed(answer.rule).await {
            Ok(assumed) => {
                tracing::info!(%rule, %source, host = %target.host, "answered AssumeRole with the dummy of the assumed role");
                let response =
                    credshim_aws::assume::answer(answer.rule.dummy(), &assumed).map(full);
                Relayed::new(
                    Outcome::Assumed(rule),
                    response,
                    Some(AwsLabels::new(&answer.labels, None)),
                )
            }
            Err(err) => {
                let why = scrubbed_text(&services.injector, err.to_string());
                tracing::warn!(%rule, %source, host = %target.host, error = %why, "could not assume the role for AssumeRole");
                let why = scrubbed_text(
                    &services.injector,
                    self.live.guide().credential_failure(&err),
                );
                let (reason, code, outcome) = credential_failure(&err, rule);
                let response = refuse_aws(
                    code,
                    Topic::Error,
                    why,
                    Format::of(parts, service),
                    refusal_code(reason),
                );
                Relayed::new(
                    outcome,
                    response,
                    Some(AwsLabels::new(&answer.labels, Some(reason))),
                )
            }
        }
    }

    fn scrubbed(
        &self,
        services: &Services,
        method: &Method,
        mut response: Response<ProxyBody>,
    ) -> Response<ProxyBody> {
        response
            .extensions_mut()
            .remove::<hyper::ext::ReasonPhrase>();
        if !services.scrub {
            return response;
        }
        let scrubber = services.injector.scrubber();
        if scrubber.is_empty() {
            return response;
        }
        let (mut parts, body) = response.into_parts();
        let has_body = scrub::may_have_body(method, parts.status);
        if has_body && scrub::is_encoded(&parts.headers) {
            tracing::warn!(
                host = %self.target.host,
                port = self.target.port,
                "upstream sent an encoded response that cannot be scrubbed"
            );
            return unscrubbable(&self.target);
        }
        if scrubber.scrub_headers(&mut parts.headers) > 0 {
            tracing::warn!(host = %self.target.host, "scrubbed secret values from response headers");
        }
        if !has_body {
            return Response::from_parts(parts, body);
        }
        parts.headers.remove(header::CONTENT_LENGTH);
        let body = ScrubBody::new(body, &scrubber, self.target.host.clone());
        Response::from_parts(parts, body.boxed())
    }

    fn scrubbed_full(
        &self,
        services: &Services,
        mut parts: http::response::Parts,
        body: bytes::Bytes,
    ) -> Response<ProxyBody> {
        parts.extensions.remove::<hyper::ext::ReasonPhrase>();
        if !services.scrub {
            return Response::from_parts(parts, full(body));
        }
        let scrubber = services.injector.scrubber();
        if scrub::is_encoded(&parts.headers) && !scrubber.is_empty() {
            tracing::warn!(
                host = %self.target.host,
                port = self.target.port,
                "upstream sent an encoded response that cannot be scrubbed"
            );
            return unscrubbable(&self.target);
        }
        let mut replaced = scrubber.scrub_headers(&mut parts.headers);
        let body = match scrubber.scrub(&body) {
            Some(clean) => {
                replaced += 1;
                bytes::Bytes::from(clean)
            }
            None => body,
        };
        if replaced > 0 {
            tracing::warn!(host = %self.target.host, "scrubbed secret values from an OAuth endpoint response");
        }
        parts
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        Response::from_parts(parts, full(body))
    }

    async fn forward(&self, parts: http::request::Parts, body: ProxyBody) -> Response<ProxyBody> {
        let target = &self.target;
        match self.send(parts, body).await {
            Ok(res) => {
                let (mut parts, body) = res.into_parts();
                strip_hop_by_hop_keeping_trailers(&mut parts.headers);
                parts.version = Version::HTTP_11;
                Response::from_parts(parts, body.boxed())
            }
            Err(SendError::BadUri) => refuse(
                StatusCode::BAD_REQUEST,
                Topic::Rejected,
                SendError::BadUri.to_string(),
            ),
            Err(err) => {
                tracing::warn!(host = %target.host, port = target.port, error = %err, "intercepted request failed");
                refuse(
                    StatusCode::BAD_GATEWAY,
                    Topic::Upstream,
                    format!(
                        "the request to {} failed: {}",
                        target.authority(),
                        error_chain(&err)
                    ),
                )
            }
        }
    }

    async fn send(
        &self,
        mut parts: http::request::Parts,
        body: ProxyBody,
    ) -> Result<Response<Incoming>, SendError> {
        strip_hop_by_hop_keeping_trailers(&mut parts.headers);
        parts.headers.remove(header::HOST);
        if parts.version == Version::HTTP_2 {
            join_cookies(&mut parts.headers);
        }
        parts.uri = absolute_uri(&self.target, &parts.uri).map_err(|_| SendError::BadUri)?;
        parts.version = Version::HTTP_11;
        Ok(self
            .client
            .request(Request::from_parts(parts, body))
            .await?)
    }

    async fn exchange(
        &self,
        services: &Services,
        exchange: Exchange<'_>,
        parts: http::request::Parts,
        body: Incoming,
    ) -> (Outcome, Response<ProxyBody>) {
        let rule = format!("oauth.{}", exchange.provider());
        let result = exchange
            .run(parts, body, |req| async move {
                let (parts, body) = req.into_parts();
                self.send(parts, full(body)).await
            })
            .await;
        match result {
            Ok(res) => {
                let (mut parts, body) = res.into_parts();
                strip_hop_by_hop(&mut parts.headers);
                parts.version = Version::HTTP_11;
                (
                    Outcome::Exchanged(rule),
                    self.scrubbed_full(services, parts, body),
                )
            }
            Err(err) => {
                tracing::warn!(
                    %rule,
                    host = %self.target.host,
                    port = self.target.port,
                    error = %err,
                    "OAuth endpoint exchange failed"
                );
                let code = err.status();
                let (outcome, topic) = if code == StatusCode::FORBIDDEN {
                    (Outcome::Denied(rule.clone()), Topic::Deny)
                } else {
                    (Outcome::Failed(rule.clone()), Topic::Error)
                };
                let why = format!("the OAuth token exchange of {rule} failed: {err}");
                (outcome, refuse(code, topic, why))
            }
        }
    }

    async fn upgrade(
        &self,
        mut parts: http::request::Parts,
        body: ProxyBody,
        protocol: HeaderValue,
    ) -> Response<ProxyBody> {
        let target = &self.target;
        let downstream = parts.extensions.remove::<OnUpgrade>();
        strip_hop_by_hop(&mut parts.headers);
        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        parts.headers.insert(header::UPGRADE, protocol);
        let Ok(host) = HeaderValue::from_str(&target.authority()) else {
            return refuse(
                StatusCode::BAD_REQUEST,
                Topic::Rejected,
                "the target is not a valid Host header",
            );
        };
        parts.headers.insert(header::HOST, host);
        parts.uri = origin_form(&parts.uri);
        let req = Request::from_parts(parts, body);
        let mut res = match self.send_upgrade(req).await {
            Ok(res) => res,
            Err(err) => {
                tracing::warn!(host = %target.host, port = target.port, error = %err, "upgrade request failed");
                return refuse(
                    StatusCode::BAD_GATEWAY,
                    Topic::Upstream,
                    format!(
                        "the upgrade request to {} failed: {}",
                        target.authority(),
                        error_chain(&err)
                    ),
                );
            }
        };
        if res.status() != StatusCode::SWITCHING_PROTOCOLS {
            let (mut parts, body) = res.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            return Response::from_parts(parts, body.boxed());
        }
        let Some(downstream) = downstream else {
            return refuse(
                StatusCode::BAD_GATEWAY,
                Topic::Rejected,
                "the client connection cannot be upgraded",
            );
        };
        let upstream = hyper::upgrade::on(&mut res);
        let host = target.host.clone();
        let idle_timeout = self.idle_timeout;
        tokio::spawn(async move {
            match tokio::try_join!(downstream, upstream) {
                Ok((downstream, upstream)) => {
                    let downstream = TokioIo::new(downstream);
                    let upstream = TokioIo::new(upstream);
                    if let Err(err) = relay(downstream, upstream, idle_timeout).await {
                        tracing::debug!(%host, error = %err, "upgraded connection closed with error");
                    }
                }
                Err(err) => tracing::debug!(%host, error = %err, "connection upgrade failed"),
            }
        });
        let (parts, body) = res.into_parts();
        Response::from_parts(parts, body.boxed())
    }

    async fn send_upgrade(
        &self,
        req: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, UpgradeError> {
        let tls = self.connector.connect_http1().await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        let host = self.target.host.clone();
        tokio::spawn(async move {
            if let Err(err) = connection.with_upgrades().await {
                tracing::debug!(%host, error = %err, "upstream upgrade connection ended with error");
            }
        });
        Ok(sender.send_request(req).await?)
    }

    fn addressed_to_target(&self, parts: &http::request::Parts) -> bool {
        let uri_authority = parts.uri.authority();
        let uri_ok = uri_authority.is_none_or(|authority| self.target.matches(authority));
        let host_ok = match parts.headers.get(header::HOST) {
            Some(value) => value
                .to_str()
                .ok()
                .and_then(|value| value.parse::<Authority>().ok())
                .is_some_and(|authority| self.target.matches(&authority)),
            None => parts.version == Version::HTTP_2 && uri_authority.is_some(),
        };
        uri_ok && host_ok
    }
}

struct Relayed {
    outcome: Outcome,
    response: Response<ProxyBody>,
    aws: Option<AwsLabels>,
}

impl Relayed {
    fn new(outcome: Outcome, response: Response<ProxyBody>, aws: Option<AwsLabels>) -> Self {
        Self {
            outcome,
            response,
            aws,
        }
    }
}

struct Holding<G> {
    body: ProxyBody,
    _guard: G,
}

impl<G: Unpin> http_body::Body for Holding<G> {
    type Data = bytes::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::pin::Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

fn unscrubbable(target: &VerifiedTarget) -> Response<ProxyBody> {
    refuse(
        StatusCode::BAD_GATEWAY,
        Topic::Error,
        format!(
            "{} sent a compressed response, which cannot be scrubbed of secrets",
            target.authority()
        ),
    )
}

pub(crate) fn scrubbed_text(injector: &Injector, text: String) -> String {
    match injector.scrubber().scrub(text.as_bytes()) {
        Some(clean) => String::from_utf8_lossy(&clean).into_owned(),
        None => text,
    }
}

pub(crate) fn credential_failure(
    err: &CredentialError,
    rule: String,
) -> (Reason, StatusCode, Outcome) {
    match err {
        CredentialError::LoginRequired(_) => (
            Reason::SsoLoginRequired,
            StatusCode::FORBIDDEN,
            Outcome::Denied(rule),
        ),
        CredentialError::Refused { .. } => (
            Reason::SsoRefused,
            StatusCode::FORBIDDEN,
            Outcome::Denied(rule),
        ),
        CredentialError::RoleRefused { .. } => (
            Reason::AssumeRoleRefused,
            StatusCode::FORBIDDEN,
            Outcome::Denied(rule),
        ),
        CredentialError::RoleUnavailable { .. } => (
            Reason::AssumeRoleUnavailable,
            StatusCode::BAD_GATEWAY,
            Outcome::Failed(rule),
        ),
        _ => (
            Reason::SsoUnavailable,
            StatusCode::BAD_GATEWAY,
            Outcome::Failed(rule),
        ),
    }
}

/// The operation as an `operations` entry (`<service>:<operation>`), from the request the client sent.
fn qualified_operation(labels: &credshim_aws::Labels) -> Option<String> {
    let operation = labels.operation.as_deref()?;
    Some(match &labels.scope {
        Some(scope) => format!(
            "{}:{operation}",
            credshim_aws::operation::signing_name(&scope.service)
        ),
        None => operation.to_string(),
    })
}

/// The service, region and operation of the client's own request: telling them back
/// reveals nothing about the rules.
fn sent_request(labels: &credshim_aws::Labels) -> String {
    let scope = labels
        .scope
        .as_ref()
        .map(|scope| format!("service {}, region {}", scope.service, scope.region));
    let operation = qualified_operation(labels).map(|operation| format!("operation {operation}"));
    let parts: Vec<String> = scope.into_iter().chain(operation).collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" (request: {})", parts.join(", "))
    }
}

fn refusal_code(reason: Reason) -> &'static str {
    match reason {
        Reason::SsoLoginRequired => "CredShimSsoLoginRequired",
        Reason::SsoRefused => "CredShimSsoRoleRefused",
        Reason::AssumeRoleRefused => "CredShimAssumeRoleRefused",
        Reason::AssumeRoleUnavailable => "CredShimAssumeRoleUnavailable",
        _ => "CredShimSsoUnavailable",
    }
}

fn strip_hop_by_hop_keeping_trailers(headers: &mut http::HeaderMap) {
    let wants_trailers = headers
        .get(header::TE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"trailers"));
    let declared: Vec<HeaderValue> = headers.get_all(header::TRAILER).iter().cloned().collect();
    strip_hop_by_hop(headers);
    if wants_trailers {
        headers.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    for value in declared {
        headers.append(header::TRAILER, value);
    }
}

fn websocket_upgrade(parts: &http::request::Parts) -> Option<HeaderValue> {
    if parts.version != Version::HTTP_11 {
        return None;
    }
    let connection_upgrade = parts
        .headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    let protocol = parts.headers.get(header::UPGRADE)?;
    let websocket = protocol.as_bytes().eq_ignore_ascii_case(b"websocket");
    (connection_upgrade && websocket).then(|| protocol.clone())
}

fn join_cookies(headers: &mut http::HeaderMap) {
    let cookies: Vec<&HeaderValue> = headers.get_all(header::COOKIE).iter().collect();
    if cookies.len() < 2 {
        return;
    }
    let sensitive = cookies.iter().any(|value| value.is_sensitive());
    let joined = cookies
        .iter()
        .map(|value| value.as_bytes())
        .collect::<Vec<_>>()
        .join(&b"; "[..]);
    if let Ok(mut value) = HeaderValue::from_bytes(&joined) {
        value.set_sensitive(sensitive);
        headers.insert(header::COOKIE, value);
    }
}

fn absolute_uri(target: &VerifiedTarget, uri: &Uri) -> Result<Uri, http::Error> {
    let path = uri
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    Uri::builder()
        .scheme("https")
        .authority(target.authority())
        .path_and_query(path)
        .build()
}

fn origin_form(uri: &Uri) -> Uri {
    let path = uri
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    Uri::from(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aws_buffer_budget_holds_a_few_full_bodies() {
        let aws = Aws::new(Vec::new(), credshim_aws::Signer::default()).with_max_body(64 * 1024);
        let budget = aws_buffer_budget(Some(&aws));
        assert_eq!(budget.available_permits(), BUFFER_BUDGET_BODIES * 65);
        assert_eq!(aws_buffer_budget(None).available_permits(), 0);
    }

    #[test]
    fn joined_cookie_stays_sensitive_when_any_crumb_was() {
        let mut headers = http::HeaderMap::new();
        let mut secret = HeaderValue::from_static("token=abc");
        secret.set_sensitive(true);
        headers.append(header::COOKIE, HeaderValue::from_static("a=1"));
        headers.append(header::COOKIE, secret);

        join_cookies(&mut headers);

        let joined = headers.get(header::COOKIE).unwrap();
        assert_eq!(joined, "a=1; token=abc");
        assert!(joined.is_sensitive());
        assert_eq!(headers.get_all(header::COOKIE).iter().count(), 1);
    }
}
