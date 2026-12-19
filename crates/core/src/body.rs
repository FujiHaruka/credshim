use http::HeaderMap;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use serde_json::Value;

use crate::policy;
use crate::rule::Location;
use crate::scan::contains;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Placement {
    Absent,
    Misplaced,
    Form {
        index: usize,
        overrides_method: bool,
    },
    Json {
        at: usize,
    },
}

pub(crate) fn accepts(location: &Location, headers: &HeaderMap) -> bool {
    let encoded = headers
        .get_all(CONTENT_ENCODING)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
    let media = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    let wanted = match location {
        Location::Form { .. } => "application/x-www-form-urlencoded",
        Location::Json { .. } => "application/json",
        _ => return false,
    };
    !encoded && media.is_some_and(|media| media.eq_ignore_ascii_case(wanted))
}

pub(crate) fn place(location: &Location, body: &[u8], dummy: &str) -> Placement {
    match location {
        Location::Form { field, .. } => place_in_form(body, field, dummy),
        Location::Json { pointer, .. } => place_in_json(body, pointer, dummy),
        _ => Placement::Absent,
    }
}

pub(crate) fn form_pairs(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    body.split(|&b| b == b'&')
}

fn place_in_form(body: &[u8], field: &str, dummy: &str) -> Placement {
    let needle = dummy.as_bytes();
    let mut found = contains(body, needle);
    let mut named = Vec::new();
    let mut overrides_method = false;
    for (index, raw) in form_pairs(body).enumerate() {
        let (name, value) = form_urlencoded::parse(raw).next().unwrap_or_default();
        if policy::is_method_override_param(name.as_bytes()) {
            overrides_method = true;
        }
        if name == field {
            named.push((index, value == dummy));
            found |= contains(value.as_bytes(), needle);
            continue;
        }
        if contains(name.as_bytes(), needle) || contains(value.as_bytes(), needle) {
            return Placement::Misplaced;
        }
    }
    if !found {
        return Placement::Absent;
    }
    match named.as_slice() {
        [(index, true)] => Placement::Form {
            index: *index,
            overrides_method,
        },
        _ => Placement::Misplaced,
    }
}

fn place_in_json(body: &[u8], pointer: &str, dummy: &str) -> Placement {
    let needle = dummy.as_bytes();
    let raw = body.windows(needle.len()).filter(|w| *w == needle).count();
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return if raw == 0 {
            Placement::Absent
        } else {
            Placement::Misplaced
        };
    };
    let decoded = occurrences(&value, dummy);
    if raw == 0 && decoded == 0 {
        return Placement::Absent;
    }
    let at_pointer = value.pointer(pointer).and_then(Value::as_str) == Some(dummy);
    if raw != 1 || decoded != 1 || !at_pointer {
        return Placement::Misplaced;
    }
    body.windows(needle.len())
        .position(|w| w == needle)
        .map_or(Placement::Misplaced, |at| Placement::Json { at })
}

fn occurrences(value: &Value, dummy: &str) -> usize {
    match value {
        Value::String(text) => usize::from(text.contains(dummy)),
        Value::Array(items) => items.iter().map(|item| occurrences(item, dummy)).sum(),
        Value::Object(fields) => fields
            .iter()
            .map(|(key, item)| usize::from(key.contains(dummy)) + occurrences(item, dummy))
            .sum(),
        _ => 0,
    }
}
