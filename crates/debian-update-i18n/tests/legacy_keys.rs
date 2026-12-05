//! 1.0 LTS keeps working: every key the 1.0 bash and Python code asks for is still in
//! `locales/en.json`, and all 1.0 keys are still in every catalog.
//!
//! 2.0 shares `locales/*.json` with 1.0 (see the crate docs), so keys may be added but never removed
//! or renamed. This test reads the 1.0 sources as they are in the repository.

use debian_update_i18n::{Key, codes, parity};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// The 1.0 programs that look up texts: bash with `$(_ KEY ...)`, Python with `_("KEY" ...)`.
const LEGACY_SOURCES: [&str; 4] = [
    "bin/debian-update-cli",
    "lib/debian-update-tray",
    "lib/debian-update-sign",
    "lib/check_backend.sh",
];

/// Keys 1.0 asks for that were never in its catalogs (1.0 shows the key itself). Listed so that the
/// test catches new losses; adding them to the catalogs is a separate decision.
const KNOWN_GAPS: [&str; 1] = ["SOON"];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The keys after each `marker` in `text` (`A-Z`, `0-9`, `_`, starting with a letter).
fn keys_after(text: &str, marker: &str) -> BTreeSet<String> {
    text.match_indices(marker)
        .filter_map(|(i, _)| {
            let rest = &text[i + marker.len()..];
            let end = rest
                .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
                .unwrap_or(rest.len());
            let key = &rest[..end];
            key.starts_with(|c: char| c.is_ascii_uppercase())
                .then(|| key.to_owned())
        })
        .collect()
}

fn legacy_keys() -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for source in LEGACY_SOURCES {
        let path = repo().join(source);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        keys.extend(keys_after(&text, "$(_ "));
        keys.extend(keys_after(&text, "_(\""));
    }
    keys
}

#[test]
fn the_scanner_finds_both_forms() {
    let text = r#"echo "$(_ CLI_TITLE version=1)"; label = _("QUIT"); x = _(k); y = "$(_ lower)""#;
    let got: Vec<String> = keys_after(text, "$(_ ")
        .into_iter()
        .chain(keys_after(text, "_(\""))
        .collect();
    assert_eq!(got, ["CLI_TITLE", "QUIT"]);
}

#[test]
fn every_key_1_0_uses_is_still_in_english() {
    let used = legacy_keys();
    assert!(used.len() > 30, "the scan found too little: {used:?}");
    let missing: Vec<&String> = used
        .iter()
        .filter(|k| !Key::ALL.iter().any(|key| key.as_str() == k.as_str()))
        .filter(|k| !KNOWN_GAPS.contains(&k.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "1.0 uses keys that are gone from locales/en.json: {missing:?}"
    );
}

#[test]
fn the_known_gaps_are_still_gaps() {
    // When a gap is filled, remove it from KNOWN_GAPS so it is protected like the rest.
    for gap in KNOWN_GAPS {
        assert!(
            !Key::ALL.iter().any(|k| k.as_str() == gap),
            "{gap} is in en.json now: remove it from KNOWN_GAPS"
        );
    }
}

#[test]
fn no_1_0_key_is_missing_in_any_catalog() {
    // 1.0 shipped all 20 catalogs complete; a 1.0 key that goes missing would show English there.
    let used = legacy_keys();
    let report = parity::check();
    let lost: Vec<_> = report
        .missing
        .iter()
        .filter(|(_, k)| used.contains(k))
        .collect();
    assert!(lost.is_empty(), "1.0 keys lost from catalogs: {lost:?}");
    assert!(codes().len() >= 20);
}
