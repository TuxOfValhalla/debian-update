//! Which language to show.
//!
//! Order (as in 1.0's `lib/debian_update_i18n.py`): the user's override, then `LC_ALL`,
//! `LC_MESSAGES`, `LANG`, `LANGUAGE`. The first candidate with a built-in catalog wins; `C`/`POSIX`, empty values and
//! languages without a catalog are skipped, so `LANG=xx_YY LANGUAGE=nb` shows Norwegian. Nothing
//! usable gives English.
//!
//! Each value is reduced as gettext does: `pt_BR.UTF-8@euro` tries `pt_BR`, then `pt`. `LANGUAGE`
//! is a colon-separated list. The 1.0 aliases are kept: `no` (Norwegian) means `nb` and `sme`
//! (Northern Sami, ISO 639-2) means `se`; `zh_CN`, `zh_TW` and `pt_BR` reach `zh` and `pt` through
//! the language part.
//!
//! Unlike 1.0, a language without a catalog does not stop the search (1.0 returned it and then
//! showed English), so the next variable still gets a chance.

use crate::{FALLBACK, supported};

/// The environment variables, in the order they are read.
pub const ENV_ORDER: [&str; 4] = ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"];

/// The override value that means "follow the system".
pub const SYSTEM: &str = "system";

/// Picks the catalog for an override and an environment (`env` returns a variable's value).
pub fn detect(override_lang: Option<&str>, env: impl Fn(&str) -> Option<String>) -> &'static str {
    if let Some(o) = override_lang.map(str::trim)
        && !o.is_empty()
        && o != SYSTEM
        && let Some(code) = resolve(o)
    {
        return code;
    }
    for var in ENV_ORDER {
        let Some(value) = env(var) else { continue };
        let entries: Vec<&str> = if var == "LANGUAGE" {
            value.split(':').collect()
        } else {
            vec![value.as_str()]
        };
        for entry in entries {
            if let Some(code) = resolve(entry) {
                return code;
            }
        }
    }
    FALLBACK
}

/// The catalog for one locale value (`nb_NO.UTF-8`), trying the full name, then the language.
fn resolve(value: &str) -> Option<&'static str> {
    let base = value.split(['.', '@']).next().unwrap_or("").trim();
    if base.is_empty() || base.eq_ignore_ascii_case("c") || base.eq_ignore_ascii_case("posix") {
        return None;
    }
    let language = base.split(['_', '-']).next().unwrap_or(base);
    let language = if language.eq_ignore_ascii_case("no") {
        "nb"
    } else if language.eq_ignore_ascii_case("sme") {
        "se"
    } else {
        language
    };
    supported(base).or_else(|| supported(language))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn override_wins() {
        assert_eq!(detect(Some("de"), env(&[("LC_ALL", "fr_FR.UTF-8")])), "de");
    }

    #[test]
    fn system_or_unknown_override_follows_the_environment() {
        assert_eq!(
            detect(Some("system"), env(&[("LANG", "fr_FR.UTF-8")])),
            "fr"
        );
        assert_eq!(detect(Some("xx"), env(&[("LANG", "fr_FR.UTF-8")])), "fr");
        assert_eq!(detect(Some(""), env(&[("LANG", "fr_FR.UTF-8")])), "fr");
    }

    #[test]
    fn variables_are_read_in_order() {
        let all = [
            ("LC_ALL", "de_DE.UTF-8"),
            ("LC_MESSAGES", "fr_FR.UTF-8"),
            ("LANG", "es_ES.UTF-8"),
            ("LANGUAGE", "it"),
        ];
        assert_eq!(detect(None, env(&all)), "de");
        assert_eq!(detect(None, env(&all[1..])), "fr");
        assert_eq!(detect(None, env(&all[2..])), "es");
        assert_eq!(detect(None, env(&all[3..])), "it");
    }

    #[test]
    fn c_posix_and_unknown_are_skipped() {
        assert_eq!(
            detect(None, env(&[("LC_ALL", "C.UTF-8"), ("LANG", "nb_NO.UTF-8")])),
            "nb"
        );
        assert_eq!(
            detect(
                None,
                env(&[
                    ("LC_ALL", "POSIX"),
                    ("LANG", "xx_YY"),
                    ("LANGUAGE", "yy:sv")
                ])
            ),
            "sv"
        );
    }

    #[test]
    fn nothing_usable_is_english() {
        assert_eq!(detect(None, env(&[])), "en");
        assert_eq!(detect(None, env(&[("LANG", "C")])), "en");
    }

    #[test]
    fn locale_forms() {
        assert_eq!(detect(None, env(&[("LANG", "nn_NO.UTF-8@nynorsk")])), "nn");
        assert_eq!(detect(None, env(&[("LANG", "no_NO.UTF-8")])), "nb");
        assert_eq!(detect(None, env(&[("LANG", "pt_BR.UTF-8")])), "pt");
        assert_eq!(detect(None, env(&[("LANG", "zh_CN.UTF-8")])), "zh");
        assert_eq!(detect(None, env(&[("LANG", "se_NO.UTF-8")])), "se");
        assert_eq!(detect(None, env(&[("LANG", "sme_NO.UTF-8")])), "se");
        assert_eq!(detect(None, env(&[("LANG", "zh_TW.UTF-8")])), "zh");
        assert_eq!(detect(None, env(&[("LC_MESSAGES", "nb_NO.UTF-8")])), "nb");
    }
}
