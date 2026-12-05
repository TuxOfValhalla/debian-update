//! i18n parity: every catalog has the English placeholders, and `en`, `nb` and `nn` have exactly
//! the same keys. Missing translations in the other languages are listed and fall back to English;
//! they do not fail the test.

use debian_update_i18n::{I18n, Key, codes, parity};

#[test]
fn all_catalogs_match_english() {
    let report = parity::check();
    // Shown with `cargo test -p debian-update-i18n --test parity -- --nocapture`.
    println!("{report}");
    println!(
        "{} catalogs, {} keys, {} missing translations, {} extra keys",
        codes().len(),
        Key::ALL.len(),
        report.missing.len(),
        report.extra.len()
    );
    assert!(report.ok(), "catalog errors:\n{report}");
}

#[test]
fn en_nb_and_nn_have_the_same_keys() {
    for code in parity::COMPLETE {
        assert!(codes().contains(&code), "locales/{code}.json is missing");
    }
    let report = parity::check();
    let gaps = report.incomplete();
    assert!(
        gaps.is_empty(),
        "en, nb and nn must have the same keys: {gaps:?}"
    );
}

#[test]
fn the_twenty_languages_of_1_0_are_built_in() {
    let want = [
        "da", "de", "en", "es", "fi", "fr", "hi", "is", "it", "ja", "ko", "nb", "nl", "nn", "pl",
        "pt", "ru", "se", "sv", "zh",
    ];
    for code in want {
        assert!(codes().contains(&code), "{code} is missing: {:?}", codes());
    }
}

#[test]
fn a_missing_translation_falls_back_to_english() {
    let report = parity::check();
    let en = I18n::new("en");
    for (lang, key) in &report.missing {
        let k = Key::ALL
            .iter()
            .find(|k| k.as_str() == key)
            .expect("missing keys are English keys");
        assert_eq!(I18n::new(lang).get(*k), en.get(*k), "{lang}: {key}");
    }
}
