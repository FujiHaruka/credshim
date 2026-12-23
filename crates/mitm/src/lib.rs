#[cfg(all(feature = "testing", not(debug_assertions)))]
compile_error!("the `testing` feature must never be enabled in a release build");

pub mod audit;
mod base_url;
pub mod ca;
mod doctor;
mod eks_token;
pub mod guide;
mod handover;
pub mod intercept;
mod live;
mod op;
pub mod proxy;
mod relay;
mod scrub;
mod sso_transport;
mod status;
mod switch_endpoint;
pub mod switchboard;
pub mod upstream;
mod view;

pub use audit::{AUDIT_TARGET, Counts, Stats};
pub use ca::{CaError, CertificateAuthority};
pub use doctor::{DOCTOR_HOST, Probe, ProbeError, probe};
pub use eks_token::{EKS_TOKEN_PATH, EksToken, TokenRequest, fetch_eks_token};
pub use guide::{Details, Guide, Topic};
pub use handover::Handover;
pub use intercept::{Intercept, VerifiedTarget};
pub use op::{Client, OpField, OpFieldRef, OpItemInfo, OpItems, OpName, OpOrigin, OpReadRequest};
pub use proxy::{BindError, Proxy, ProxyConfig, Reload, Reloader};
pub use sso_transport::UpstreamTransport;
pub use status::{ControlAnswer, ControlRequest, serve_status};
pub use switch_endpoint::{fetch_switches, lower_switch};
pub use switchboard::Switchboard;
pub use upstream::Upstream;
#[cfg(feature = "testing")]
pub use upstream::{TESTING_HOOKS_MARKER, TestingHooks};
pub use view::{
    AddRequest, Changes, MAX_AUDIT_ENTRIES, View, ViewAnswer, ViewRequest, ask_view, serve_view,
};
