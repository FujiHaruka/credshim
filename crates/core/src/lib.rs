pub mod base_url;
mod body;
pub mod dummy;
pub mod inject;
pub mod policy;
pub mod rule;
pub mod rules;
mod scan;
pub mod scrub;
pub mod switch;

pub const AUDIT_TARGET: &str = "credshim::audit";

pub use base_url::{BaseUrlError, BaseUrls, Resolved};
pub use inject::{
    BodyVerdict, InjectError, Injector, InjectorError, MAX_SIGN_IN_BODY, ScrubSource, Secrets,
    TokenResolver, Verdict,
};
pub use policy::{Limiter, Limits, OverLimit, Permit, Policy, PolicyError};
pub use rule::{
    Attach, Binding, BindingError, DEFAULT_PORT, InjectSpec, Location, Rule, RuleError, RuleSpec,
    SecretRef, Switch,
};
pub use rules::{Action, Decision, Destination, Edit, RuleSet};
pub use scan::{appears_in, decode_basic};
pub use scrub::{ScrubStream, Scrubber};
pub use switch::{State, Status, SwitchError, Switches};
