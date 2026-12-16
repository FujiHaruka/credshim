use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use http::header::{self, HeaderValue};
use http::request::Parts;
use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use secrecy::SecretString;

use credshim_aws::Reason;
use credshim_aws::eks::{self, ApiVersion};

use crate::audit::{self, AwsLabels, Entry, Outcome};
use crate::doctor::{self, DOCTOR_HOST, ProbeError};
use crate::guide::{Topic, over_limit, refuse};
use crate::intercept::credential_failure;
use crate::live::Live;
use crate::proxy::{ProxyBody, full};

pub const EKS_TOKEN_PATH: &str = "/aws/eks/token";
const DUMMY_HEADER: &str = "x-credshim-aws-access-key-id";
const CLUSTER: &str = "cluster";
const REGION: &str = "region";
const API_VERSION: &str = "api_version";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRequest {
    pub cluster: String,
    pub region: String,
    pub api_version: ApiVersion,
}

impl TokenRequest {
    fn path_and_query(&self) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair(CLUSTER, &self.cluster)
            .append_pair(REGION, &self.region)
            .append_pair(API_VERSION, self.api_version.as_str())
            .finish();
        format!("{EKS_TOKEN_PATH}?{query}")
    }

    fn parse(query: Option<&str>) -> Result<Self, String> {
        let pairs: Vec<(String, String)> =
            form_urlencoded::parse(query.unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        let value = |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let cluster = value(CLUSTER).unwrap_or_default();
        if !eks::is_cluster_name(cluster) {
            return Err(
                "cluster must be an EKS cluster name (1..=100 letters, digits, '-' or '_')".into(),
            );
        }
        let region = value(REGION).unwrap_or_default();
        if !eks::is_region(region) {
            return Err("region must be an AWS region name such as ap-northeast-1".into());
        }
        let api_version = match value(API_VERSION) {
            None => ApiVersion::default(),
            Some(version) => ApiVersion::parse(version).ok_or_else(|| {
                let accepted: Vec<&str> = ApiVersion::ALL
                    .into_iter()
                    .map(ApiVersion::as_str)
                    .collect();
                format!("api_version must be one of {}", accepted.join(", "))
            })?,
        };
        Ok(Self {
            cluster: cluster.to_string(),
            region: region.to_string(),
            api_version,
        })
    }
}

#[derive(Debug)]
pub enum EksToken {
    Issued(SecretString),
    Refused { status: u16, message: String },
}

pub async fn fetch_eks_token(
    proxy: SocketAddr,
    ca_pem: &str,
    ca_label: &str,
    dummy: &str,
    request: &TokenRequest,
    timeout: Duration,
) -> Result<EksToken, ProbeError> {
    let answer = doctor::send(
        proxy,
        ca_pem,
        ca_label,
        &request.path_and_query(),
        &[(DUMMY_HEADER, dummy)],
        timeout,
    )
    .await?;
    let body = String::from_utf8_lossy(&answer.body).into_owned();
    if answer.status == StatusCode::OK {
        return Ok(EksToken::Issued(SecretString::from(body)));
    }
    Ok(EksToken::Refused {
        status: answer.status.as_u16(),
        message: body,
    })
}

pub(crate) async fn respond(req: Request<Incoming>, live: &Live) -> Response<ProxyBody> {
    let (req, _) = req.into_parts();
    let entry = Entry {
        ingress: "eks_token",
        scheme: "https",
        host: DOCTOR_HOST,
        port: 443,
        method: &req.method,
        path: req.uri.path(),
    };
    let (outcome, labels, response) = issue(&req, live).await;
    audit::record(&entry, Some(&labels), &outcome, response, live)
}

async fn issue(req: &Parts, live: &Live) -> (Outcome, AwsLabels, Response<ProxyBody>) {
    let mut labels = AwsLabels {
        service: eks::SERVICE.to_string(),
        operation: eks::OPERATION.to_string(),
        ..AwsLabels::default()
    };
    if req.method != Method::GET {
        return (
            Outcome::Rejected,
            labels,
            refuse(
                StatusCode::METHOD_NOT_ALLOWED,
                Topic::Rejected,
                "the EKS token endpoint answers only GET",
            ),
        );
    }
    let request = match TokenRequest::parse(req.uri.query()) {
        Ok(request) => request,
        Err(why) => {
            return (
                Outcome::Rejected,
                labels,
                refuse(StatusCode::BAD_REQUEST, Topic::Rejected, why),
            );
        }
    };
    labels.region.clone_from(&request.region);
    labels.cluster.clone_from(&request.cluster);
    let dummy = req
        .headers
        .get(DUMMY_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let routing = live.current();
    let Some((aws, rule)) = routing
        .services
        .aws
        .as_deref()
        .and_then(|aws| aws.rule_with_dummy(dummy).map(|rule| (aws, rule)))
    else {
        tracing::warn!(cluster = %request.cluster, "EKS token refused: no AWS rule has this dummy");
        labels.reason = Reason::UnknownDummy.name();
        return (
            Outcome::Blocked,
            labels,
            refuse(
                StatusCode::FORBIDDEN,
                Topic::Deny,
                Reason::UnknownDummy.describe(),
            ),
        );
    };
    let name = rule.name().to_string();
    if !aws.is_on(rule) {
        tracing::warn!(rule = %name, cluster = %request.cluster, "EKS token refused: the rule is switched off");
        labels.reason = Reason::SwitchedOff.name();
        let why = live
            .guide()
            .switched_off("AWS rule", &name, &rule.switch().name);
        return (
            Outcome::Off(name),
            labels,
            refuse(StatusCode::FORBIDDEN, Topic::Off, why),
        );
    }
    if let Err(reason) = eks::check(rule, &request.cluster, &request.region) {
        tracing::warn!(rule = %name, cluster = %request.cluster, region = %request.region, reason = reason.name(), "EKS token refused");
        labels.reason = reason.name();
        let why = format!(
            "AWS rule {name}, cluster {}: {}",
            request.cluster,
            reason.describe()
        );
        let (outcome, topic) = match reason {
            Reason::EksClusterNotAllowed | Reason::OperationNotAllowed => {
                (Outcome::NotAllowed(name), Topic::NotAllowed)
            }
            _ => (Outcome::Denied(name), Topic::Deny),
        };
        return (outcome, labels, refuse(StatusCode::FORBIDDEN, topic, why));
    }
    let _permit = match aws.admit(rule) {
        Ok(permit) => permit,
        Err(over) => {
            tracing::warn!(rule = %name, limit = over.limit, "EKS token refused: the rule is over its limits");
            labels.reason = Reason::Limited.name();
            return (Outcome::Limited(name), labels, over_limit(&over, None));
        }
    };
    let credentials = match aws.credentials(rule).await {
        Ok(credentials) => credentials,
        Err(err) => {
            tracing::warn!(rule = %name, error = %err, "no usable AWS credentials for the EKS token");
            let why = err.to_string();
            let (reason, status, outcome) = credential_failure(&err, name);
            labels.reason = reason.name();
            return (outcome, labels, refuse(status, Topic::Error, why));
        }
    };
    let issued = SystemTime::now();
    match eks::token(&credentials, &request.cluster, &request.region, issued) {
        Ok(token) => {
            tracing::info!(rule = %name, cluster = %request.cluster, region = %request.region, "EKS token issued");
            let mut response = Response::new(full(eks::exec_credential(
                &token,
                request.api_version,
                issued,
            )));
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            (Outcome::Issued(name), labels, response)
        }
        Err(err) => {
            tracing::warn!(rule = %name, error = %err, "the EKS token could not be signed");
            let why = format!("AWS rule {name}: the EKS token could not be signed: {err}");
            (
                Outcome::Failed(name),
                labels,
                refuse(StatusCode::INTERNAL_SERVER_ERROR, Topic::Error, why),
            )
        }
    }
}
