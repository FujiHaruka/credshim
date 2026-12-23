use serde::{Deserialize, Serialize};

use crate::handover::Handover;
use crate::view::ViewAnswer;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpName {
    pub id: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpItemInfo {
    pub name: String,
    pub vault: OpName,
    pub id: String,
    pub title: String,
    pub category: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OpField {
    pub id: String,
    pub label: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<OpName>,
    pub concealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Handover>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpFieldRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    pub field: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OpOrigin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpReadRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    pub item: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<OpFieldRef>>,
    #[serde(default)]
    pub reveal: bool,
    #[serde(default)]
    pub origin: OpOrigin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client {
    pub uid: u32,
    pub pid: Option<i32>,
}

pub trait OpItems: Send + Sync {
    fn list(&self) -> ViewAnswer;
    fn read(&self, client: Client, request: OpReadRequest) -> ViewAnswer;
}
