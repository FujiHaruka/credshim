use std::io::Write;

use anyhow::{Context, bail, ensure};
use credshim_mitm::{Handover, OpField, OpFieldRef, OpItemInfo, OpName};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{ItemRef, field_ref, same};

const NOTES: &str = "NOTES";
const ONE_TIME_PASSWORD: &str = "OTP";
const PLAIN_KINDS: [&str; 7] = [
    "STRING",
    "EMAIL",
    "URL",
    "DATE",
    "MONTH_YEAR",
    "PHONE",
    "MENU",
];

#[derive(Debug, Serialize, Deserialize)]
pub struct StoredItem {
    pub vault: OpName,
    pub id: String,
    pub title: String,
    pub category: String,
    pub fields: Vec<OpField>,
}

#[derive(Deserialize)]
struct ExportedItem {
    id: String,
    title: String,
    #[serde(default)]
    category: String,
    vault: OpName,
    #[serde(default)]
    fields: Vec<ExportedField>,
}

#[derive(Deserialize)]
struct ExportedField {
    id: String,
    #[serde(default)]
    label: String,
    #[serde(rename = "type", default)]
    kind: String,
    purpose: Option<String>,
    section: Option<ExportedSection>,
    value: Option<Handover>,
}

#[derive(Deserialize)]
struct ExportedSection {
    id: String,
    #[serde(default)]
    label: String,
}

fn is_concealed(kind: &str, purpose: Option<&str>) -> bool {
    purpose == Some(NOTES) || !PLAIN_KINDS.contains(&kind)
}

impl StoredItem {
    pub fn from_export(json: &[u8]) -> anyhow::Result<Self> {
        let item: ExportedItem = serde_json::from_slice(json).map_err(|err| {
            anyhow::anyhow!(
                "op printed something other than an item (line {}, column {})",
                err.line(),
                err.column()
            )
        })?;
        let fields = item
            .fields
            .into_iter()
            .filter(|field| field.kind != ONE_TIME_PASSWORD)
            .filter_map(|field| {
                let value = field.value?;
                Some(OpField {
                    concealed: is_concealed(&field.kind, field.purpose.as_deref()),
                    label: if field.label.is_empty() {
                        field.id.clone()
                    } else {
                        field.label
                    },
                    id: field.id,
                    kind: field.kind,
                    purpose: field.purpose,
                    section: field.section.map(|section| OpName {
                        id: section.id,
                        name: section.label,
                    }),
                    value: Some(value),
                })
            })
            .collect();
        Ok(Self {
            vault: item.vault,
            id: item.id,
            title: item.title,
            category: item.category,
            fields,
        })
    }

    pub fn from_secret(secret: &SecretString) -> anyhow::Result<Self> {
        Self::from_stored(secret.expose_secret().as_bytes())
    }

    pub fn from_stored(json: &[u8]) -> anyhow::Result<Self> {
        serde_json::from_slice(json).map_err(|err| {
            anyhow::anyhow!(
                "the stored item is damaged (line {}, column {})",
                err.line(),
                err.column()
            )
        })
    }

    pub fn to_json(&self) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(
            serde_json::to_vec(self).context("could not encode the item")?,
        ))
    }

    pub fn to_secret(&self) -> anyhow::Result<SecretString> {
        serde_json::to_string(self)
            .map(SecretString::from)
            .context("could not encode the item")
    }

    pub fn matches(&self, reference: &ItemRef) -> bool {
        named(&self.vault, &reference.vault)
            && (same(&self.id, &reference.item) || same(&self.title, &reference.item))
    }

    pub fn info(&self, name: &str) -> OpItemInfo {
        OpItemInfo {
            name: name.to_string(),
            vault: self.vault.clone(),
            id: self.id.clone(),
            title: self.title.clone(),
            category: self.category.clone(),
        }
    }

    pub fn keep(&mut self, fields: Option<&[String]>) -> anyhow::Result<()> {
        let Some(fields) = fields else {
            return Ok(());
        };
        let wanted: Vec<OpFieldRef> = fields.iter().map(|field| field_ref(field)).collect();
        for (reference, text) in wanted.iter().zip(fields) {
            ensure!(
                self.fields.iter().any(|field| is_field(field, reference)),
                "the item has no field {text:?} with a value; it has: {}",
                labels(&self.fields)
            );
        }
        self.fields
            .retain(|field| wanted.iter().any(|reference| is_field(field, reference)));
        Ok(())
    }

    pub fn select(self, wanted: Option<&[OpFieldRef]>) -> anyhow::Result<Vec<OpField>> {
        let Some(wanted) = wanted else {
            return Ok(self.fields);
        };
        let available = labels(&self.fields);
        let mut rest: Vec<Option<OpField>> = self.fields.into_iter().map(Some).collect();
        let mut selected = Vec::with_capacity(wanted.len());
        for reference in wanted {
            let index = find(&rest, reference, &available)?;
            selected.push(
                rest[index]
                    .take()
                    .context("the same field was asked for twice")?,
            );
        }
        Ok(selected)
    }
}

fn find(
    fields: &[Option<OpField>],
    reference: &OpFieldRef,
    available: &str,
) -> anyhow::Result<usize> {
    let matching = |by_id: bool| -> Vec<usize> {
        fields
            .iter()
            .enumerate()
            .filter(|(_, field)| {
                field.as_ref().is_some_and(|field| {
                    is_field(field, reference) && (!by_id || field.id == reference.field)
                })
            })
            .map(|(index, _)| index)
            .collect()
    };
    let shown = shown_ref(reference);
    let by_id = matching(true);
    let found = if by_id.len() == 1 {
        by_id
    } else {
        matching(false)
    };
    match found.as_slice() {
        [index] => Ok(*index),
        [] => bail!(
            "the item has no field {shown:?} (or it was asked for twice); it has: {available}"
        ),
        _ => bail!("several fields are called {shown:?}; name the section or use the field's id"),
    }
}

fn shown_ref(reference: &OpFieldRef) -> String {
    match &reference.section {
        Some(section) => format!("{section}/{}", reference.field),
        None => reference.field.clone(),
    }
}

fn is_field(field: &OpField, reference: &OpFieldRef) -> bool {
    let section = match (&reference.section, &field.section) {
        (None, _) => true,
        (Some(wanted), Some(section)) => named(section, wanted),
        (Some(_), None) => false,
    };
    section && (same(&field.id, &reference.field) || same(&field.label, &reference.field))
}

pub fn named(name: &OpName, wanted: &str) -> bool {
    same(&name.id, wanted) || (!name.name.is_empty() && same(&name.name, wanted))
}

pub fn path_of(field: &OpField) -> String {
    match &field.section {
        Some(section) if !section.name.is_empty() => format!("{}/{}", section.name, field.label),
        _ => field.label.clone(),
    }
}

pub fn labels<'a>(fields: impl IntoIterator<Item = &'a OpField>) -> String {
    fields
        .into_iter()
        .map(path_of)
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn write_value(out: &mut dyn Write, value: &SecretString) -> std::io::Result<()> {
    out.write_all(value.expose_secret().as_bytes())
}

pub fn write_csv(out: &mut dyn Write, values: &[SecretString]) -> std::io::Result<()> {
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        let text = value.expose_secret();
        if text.contains(['"', ',', '\n', '\r']) {
            let quoted = Zeroizing::new(text.replace('"', "\"\""));
            out.write_all(b"\"")?;
            out.write_all(quoted.as_bytes())?;
            out.write_all(b"\"")?;
        } else {
            out.write_all(text.as_bytes())?;
        }
    }
    out.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use credshim_testkit::fake_secret;

    fn export() -> (StoredItem, String) {
        let real = fake_secret("op-item");
        let json = serde_json::json!({
            "id": "itemid", "title": "Deploy key", "category": "LOGIN",
            "vault": {"id": "vaultid", "name": "Example"},
            "fields": [
                {"id": "username", "type": "STRING", "label": "username", "value": "deploy"},
                {"id": "password", "type": "CONCEALED", "label": "password", "value": real},
                {"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": "n"},
                {"id": "f1", "type": "STRING", "label": "host", "value": "a", "section": {"id": "s1", "label": "staging"}},
                {"id": "f2", "type": "STRING", "label": "host", "value": "b", "section": {"id": "s2", "label": "production"}},
                {"id": "otp", "type": "OTP", "label": "code", "value": "otpauth://x"},
                {"id": "empty", "type": "STRING", "label": "empty"},
                {"id": "new", "type": "SOMETHING_NEW", "label": "new", "value": "x"},
            ],
        });
        (
            StoredItem::from_export(json.to_string().as_bytes()).unwrap(),
            real,
        )
    }

    fn chosen(fields: &[&str]) -> anyhow::Result<Vec<String>> {
        let wanted: Vec<OpFieldRef> = fields.iter().map(|field| field_ref(field)).collect();
        Ok(export()
            .0
            .select(Some(&wanted))?
            .into_iter()
            .map(|field| field.id)
            .collect())
    }

    #[test]
    fn everything_but_plain_kinds_is_concealed_and_one_time_passwords_are_left_out() {
        let (item, _) = export();
        let concealed: Vec<(&str, bool)> = item
            .fields
            .iter()
            .map(|field| (field.id.as_str(), field.concealed))
            .collect();
        assert_eq!(
            concealed,
            [
                ("username", false),
                ("password", true),
                ("notesPlain", true),
                ("f1", false),
                ("f2", false),
                ("new", true),
            ]
        );
    }

    #[test]
    fn a_field_is_found_by_id_label_or_section_and_never_guessed() {
        assert_eq!(chosen(&["Password", "f2"]).unwrap(), ["password", "f2"]);
        assert_eq!(chosen(&["production/host"]).unwrap(), ["f2"]);
        assert!(format!("{:#}", chosen(&["host"]).unwrap_err()).contains("several fields"));
        assert!(format!("{:#}", chosen(&["missing"]).unwrap_err()).contains("no field"));
        assert!(chosen(&["password", "password"]).is_err());
    }

    #[test]
    fn only_the_configured_fields_are_kept() {
        let (mut item, _) = export();
        item.keep(Some(&["password".to_string()])).unwrap();
        assert_eq!(labels(&item.fields), "password");
        let err = item.keep(Some(&["username".to_string()])).unwrap_err();
        assert!(err.to_string().contains("no field \"username\""), "{err}");
    }

    #[test]
    fn values_stay_out_of_debug_output_and_errors() {
        let (item, real) = export();
        assert!(!format!("{item:?}").contains(&real));
        let stored = item.to_secret().unwrap();
        let again = StoredItem::from_secret(&stored).unwrap();
        assert_eq!(again.fields.len(), item.fields.len());
        let err =
            StoredItem::from_export(format!("{{\"id\": \"{real}\"}}").as_bytes()).unwrap_err();
        assert!(!format!("{err:#}").contains(&real));
        let err = StoredItem::from_export(
            format!("{{\"id\": \"a\", \"title\": \"t\", \"vault\": \"{real}\"}}").as_bytes(),
        )
        .unwrap_err();
        assert!(!format!("{err:?}").contains(&real));
    }

    #[test]
    fn values_with_separators_are_quoted() {
        let mut out = Vec::new();
        let values = ["plain", "a,b", "x\n\"y\""].map(SecretString::from);
        write_csv(&mut out, &values).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "plain,\"a,b\",\"x\n\"\"y\"\"\"\n"
        );
    }
}
