use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::ca::LeafCert;

#[derive(Clone, Debug)]
pub struct Published {
    pub path: String,
    pub authorization: Option<String>,
    pub body: Value,
}

struct Shared {
    published: Mutex<Vec<Published>>,
    status: Mutex<StatusCode>,
}

pub struct MockNtfy {
    addr: SocketAddr,
    shared: Arc<Shared>,
    accept_loop: JoinHandle<()>,
}

impl Drop for MockNtfy {
    fn drop(&mut self) {
        self.accept_loop.abort();
    }
}

impl MockNtfy {
    pub async fn start(leaf: LeafCert) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Shared {
            published: Mutex::default(),
            status: Mutex::new(StatusCode::OK),
        });
        let router = Router::new().fallback(publish).with_state(shared.clone());
        let acceptor = TlsAcceptor::from(leaf.server_config(&[b"http/1.1"]));
        let accept_loop = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                let router = router.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), TowerToHyperService::new(router))
                            .await;
                    }
                });
            }
        });
        Self {
            addr,
            shared,
            accept_loop,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn published(&self) -> Vec<Published> {
        self.shared.published.lock().unwrap().clone()
    }

    pub fn answer_with(&self, status: StatusCode) {
        *self.shared.status.lock().unwrap() = status;
    }
}

async fn publish(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes: Bytes = body
        .collect()
        .await
        .map(|collected| collected.to_bytes())
        .unwrap_or_default();
    let status = *shared.status.lock().unwrap();
    if status.is_success() {
        shared.published.lock().unwrap().push(Published {
            path: parts.uri.path().to_string(),
            authorization: parts
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string),
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        });
    }
    (status, "{}").into_response()
}
