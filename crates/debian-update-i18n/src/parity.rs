//! Do all catalogs match `en.json`?
//!
//! A missing (or empty) translation is not an error: it falls back to English and is listed, so it
//! can be translated later. Errors are what would show
//! the user something wrong: a catalog that is not valid JSON, a placeholder that differs from the
//! English one (a `{count}` that is never filled, or one that is lost), or a value of another type.

use crate::{FALLBACK, catalogs, placeholders};

/// The languages every new key must have from the start (`AGENTS.md`, plan §3.1): no missing and
/// no extra keys are allowed in these. The other catalogs may lag behind and show English.
pub const COMPLETE: [&str; 3] = ["en", "nb", "nn"];
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt;

/// The result of [`check`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// `(language, key)`: no translation (or an empty one); English is shown.
    pub missing: Vec<(&'static str, String)>,
    /// `(language, key)`: a key `en.json` does not have; never shown.
    pub extra: Vec<(&'static str, String)>,
    /// Problems that fail the test.
    pub errors: Vec<String>,
}

impl Report {
    /// True when there are no errors (missing and extra keys are allowed).
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// Missing and extra keys in the [`COMPLETE`] languages, as `(language, key)`.
    pub fn incomplete(&self) -> Vec<(&'static str, &str)> {
        self.missing
            .iter()
            .chain(&self.extra)
            .filter(|(l, _)| COMPLETE.contains(l))
            .map(|(l, k)| (*l, k.as_str()))
            .collect()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for e in &self.errors {
            writeln!(f, "ERROR   {e}")?;
        }
        for (l, k) in &self.missing {
            writeln!(f, "missing {l}: {k} (English is shown)")?;
        }
        for (l, k) in &self.extra {
            writeln!(f, "extra   {l}: {k} (not in en.json, never shown)")?;
        }
        Ok(())
    }
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Compares every built-in catalog with English.
pub fn check() -> Report {
    let mut r = Report::default();
    let Some(en) = catalogs()
        .iter()
        .find(|c| c.code == FALLBACK)
        .and_then(|c| c.entries.as_ref().ok())
    else {
        r.errors
            .push("en.json is missing or not a JSON object".to_owned());
        return r;
    };
    for c in catalogs() {
        if c.code == FALLBACK {
            continue;
        }
        let entries = match &c.entries {
            Ok(m) => m,
            Err(e) => {
                r.errors
                    .push(format!("{}.json cannot be read: {e}", c.code));
                continue;
            }
        };
        for (key, en_value) in en {
            match entries.get(key) {
                None => r.missing.push((c.code, key.clone())),
                Some(Value::String(s)) if s.is_empty() => r.missing.push((c.code, key.clone())),
                Some(v) if kind(v) != kind(en_value) => r.errors.push(format!(
                    "{}.json {key}: is a {}, en.json has a {}",
                    c.code,
                    kind(v),
                    kind(en_value)
                )),
                Some(Value::String(s)) => {
                    let want = en_value.as_str().map(placeholders).unwrap_or_default();
                    let got = placeholders(s);
                    if got != want {
                        r.errors.push(format!(
                            "{}.json {key}: placeholders {} differ from English {}",
                            c.code,
                            show(&got),
                            show(&want)
                        ));
                    }
                }
                Some(_) => {}
            }
        }
        for key in entries.keys() {
            if !en.contains_key(key) {
                r.extra.push((c.code, key.clone()));
            }
        }
    }
    r
}

fn show(set: &BTreeSet<String>) -> String {
    let v: Vec<String> = set.iter().map(|p| format!("{{{p}}}")).collect();
    format!("[{}]", v.join(", "))
}
