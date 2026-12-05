//! Translations for debian-update 2.0 (D12, `docs/PROJECT_PLAN_2.0.md` §3.1). Ported from the
//! Fedora port's `fedora-update-i18n`.
//!
//! # Where the catalog lives
//!
//! 2.0 uses the same catalog as 1.0 LTS: the repository's `locales/*.json` (20 languages). There is
//! no second copy. The reasons:
//!
//! * the 20 translations exist once, so a fix in one language reaches both versions;
//! * 1.0 keeps working unchanged: its Python engine (`lib/debian_update_i18n.py`) reads the files
//!   at run time and `build_deb.sh` ships them, and both ignore keys they do not use;
//! * the rule is therefore **add, never change or remove a 1.0 key**. The test
//!   `tests/legacy_keys.rs` reads the 1.0 sources and fails if a key they use disappears.
//!
//! New 2.0 strings go into at least `en.json`, `nb.json` and `nn.json` (`AGENTS.md`, plan §3.1);
//! the other 17 languages fall back to English until they are translated. `tests/parity.rs` proves
//! that `en`, `nb` and `nn` have the same keys and that every catalog has the English placeholders.
//!
//! # How it works
//!
//! * The catalogs are built into the binary (`include_str!`); `build.rs` turns the keys of
//!   `locales/en.json` into the [`Key`] enum, so a missing key is a compile error, not a blank line
//!   on the user's screen. This is the plan's `tr(KEY, english)`: the English text is the `en.json`
//!   entry, shown as the doc of each [`Key`] variant, so it cannot drift from the code.
//! * A key that a catalog lacks (or leaves empty) falls back to English, as in the 1.0 Python
//!   engine. [`parity::check`] lists them; only a placeholder or type mismatch is an error.
//! * The language comes from the user's override, then `LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE`
//!   ([`lang`]).
//! * The override lives in `~/.config/debian-update/config.json` (the 1.0 file and key), which
//!   keeps keys it does not know ([`config`]).
//!
//! ```
//! use debian_update_i18n::{I18n, Key};
//!
//! let en = I18n::new("en");
//! assert_eq!(en.fmt(Key::UPDATES_AVAILABLE, &[("count", &3)]), "Updates available: 3");
//! ```

pub mod config;
pub mod lang;
pub mod parity;

use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt::{Display, Write as _};
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/keys.rs"));

mod generated {
    include!(concat!(env!("OUT_DIR"), "/catalogs.rs"));
}

/// The fallback language and the source of the keys.
pub const FALLBACK: &str = "en";

/// One parsed catalog.
#[derive(Debug)]
pub(crate) struct Catalog {
    pub(crate) code: &'static str,
    /// `Err` when the file is not a JSON object; the language then shows English.
    pub(crate) entries: Result<Map<String, Value>, String>,
}

fn catalogs() -> &'static [Catalog] {
    static PARSED: OnceLock<Vec<Catalog>> = OnceLock::new();
    PARSED.get_or_init(|| {
        generated::CATALOGS
            .iter()
            .map(|(code, text)| Catalog {
                code,
                entries: match serde_json::from_str::<Value>(text) {
                    Ok(Value::Object(m)) => Ok(m),
                    Ok(_) => Err("not a JSON object".to_owned()),
                    Err(e) => Err(e.to_string()),
                },
            })
            .collect()
    })
}

fn catalog(code: &str) -> Option<&'static Catalog> {
    catalogs().iter().find(|c| c.code == code)
}

fn entries(code: &str) -> Option<&'static Map<String, Value>> {
    catalog(code).and_then(|c| c.entries.as_ref().ok())
}

/// The codes of all built-in catalogs, sorted (`da`, `de`, `en`, ...).
pub fn codes() -> Vec<&'static str> {
    catalogs().iter().map(|c| c.code).collect()
}

/// The built-in catalog code for `code`, if there is one. Compares without case and treats `-` and
/// `_` alike (`pt-br` finds `pt_BR`).
pub fn supported(code: &str) -> Option<&'static str> {
    let norm = |s: &str| s.to_ascii_lowercase().replace('-', "_");
    let want = norm(code);
    catalogs()
        .iter()
        .find(|c| norm(c.code) == want)
        .map(|c| c.code)
}

/// Every language with its own name (`LANG_NAME`), for the tray's language menu.
pub fn languages() -> Vec<(&'static str, &'static str)> {
    catalogs()
        .iter()
        .map(|c| {
            let name = entries(c.code)
                .and_then(|m| m.get(Key::LANG_NAME.as_str()))
                .and_then(Value::as_str)
                .unwrap_or(c.code);
            (c.code, name)
        })
        .collect()
}

/// The texts of one language, with English behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct I18n {
    lang: &'static str,
}

impl I18n {
    /// The language `code`, or English when there is no such catalog.
    pub fn new(code: &str) -> I18n {
        I18n {
            lang: supported(code).unwrap_or(FALLBACK),
        }
    }

    /// The language from the user's override (from [`config::Config::language_override`]) and the
    /// process environment, in the order of [`lang::detect`].
    pub fn detect(override_lang: Option<&str>) -> I18n {
        I18n {
            lang: lang::detect(override_lang, |k| std::env::var(k).ok()),
        }
    }

    /// The catalog code in use.
    pub fn lang(&self) -> &'static str {
        self.lang
    }

    /// The raw catalog value of `key`: this language, else English. For non-text entries.
    pub fn value(&self, key: Key) -> Option<&'static Value> {
        let k = key.as_str();
        let usable = |v: &&Value| !matches!(v, Value::String(s) if s.is_empty());
        entries(self.lang)
            .and_then(|m| m.get(k))
            .filter(usable)
            .or_else(|| entries(FALLBACK).and_then(|m| m.get(k)))
    }

    /// The text of `key`: this language, else English (also for an empty translation), else the key
    /// itself, so a gap never prints an empty line.
    pub fn get(&self, key: Key) -> &'static str {
        self.value(key)
            .and_then(Value::as_str)
            .unwrap_or(key.as_str())
    }

    /// The text of `key` with `{name}` placeholders filled in. `{{` and `}}` are a literal brace;
    /// a placeholder without a value stays as it is.
    pub fn fmt(&self, key: Key, args: &[(&str, &dyn Display)]) -> String {
        fill(self.get(key), args)
    }
}

/// Fills `{name}` placeholders in `template` (Python `str.format` style, names only).
pub fn fill(template: &str, args: &[(&str, &dyn Display)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..1]);
            rest = &tail[2..];
            continue;
        }
        if tail.starts_with('{')
            && let Some(end) = tail.find('}')
        {
            let name = &tail[1..end];
            if let Some((_, v)) = args.iter().find(|(n, _)| *n == name) {
                let _ = write!(out, "{v}");
                rest = &tail[end + 1..];
                continue;
            }
            out.push_str(&tail[..=end]);
            rest = &tail[end + 1..];
            continue;
        }
        out.push_str(&tail[..1]);
        rest = &tail[1..];
    }
    out.push_str(rest);
    out
}

/// The placeholder names in a text (`{count}` gives `count`). Escaped braces (`{{`, `}}`) are not
/// placeholders.
pub fn placeholders(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = text;
    while let Some(i) = rest.find(['{', '}']) {
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            rest = &tail[2..];
            continue;
        }
        if tail.starts_with('{')
            && let Some(end) = tail.find('}')
        {
            found.insert(tail[1..end].to_owned());
            rest = &tail[end + 1..];
            continue;
        }
        rest = &tail[1..];
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_text_and_placeholders() {
        let en = I18n::new("en");
        assert_eq!(en.lang(), "en");
        assert_eq!(en.get(Key::SYSTEM_UP_TO_DATE), "System is up to date");
        assert_eq!(
            en.fmt(Key::AGO_HOURS_MINS, &[("hours", &2), ("mins", &5)]),
            "2h 5m ago"
        );
    }

    #[test]
    fn unknown_language_is_english() {
        assert_eq!(I18n::new("xx").lang(), "en");
        assert_eq!(I18n::new("NB").lang(), "nb");
    }

    #[test]
    fn every_key_has_english_text() {
        let en = I18n::new("en");
        for k in Key::ALL {
            assert!(
                en.value(*k).is_some(),
                "{} has no English entry",
                k.as_str()
            );
        }
    }

    #[test]
    fn translations_are_used() {
        let nb = I18n::new("nb");
        assert_ne!(nb.get(Key::LANG_NAME), I18n::new("en").get(Key::LANG_NAME));
    }

    #[test]
    fn fill_handles_escapes_and_unknown_names() {
        assert_eq!(fill("{a} and {b}", &[("a", &1)]), "1 and {b}");
        assert_eq!(fill("{{a}} {a}", &[("a", &"x")]), "{a} x");
        assert_eq!(fill("open { brace", &[]), "open { brace");
        assert_eq!(fill("a } b", &[]), "a } b");
    }

    #[test]
    fn placeholders_are_found() {
        let p = placeholders("{days}d {hours}h ago, {{literal}}");
        assert_eq!(p.into_iter().collect::<Vec<_>>(), ["days", "hours"]);
    }

    #[test]
    fn languages_have_names() {
        let langs = languages();
        assert!(langs.contains(&("en", "English")));
        assert_eq!(langs.len(), codes().len());
    }
}
