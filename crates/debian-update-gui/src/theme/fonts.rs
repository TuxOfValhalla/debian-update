//! The fonts of the window: Noto Sans Regular for the text and Noto Sans Medium for titles,
//! buttons and captions, built into the program, so every machine and every golden image draws
//! the same letters.
//!
//! Copied from Norse ParaCAD (`01_RuneForge/crates/sf-gui/src/fonts.rs` and
//! `assets/fonts/`, 2026-11-21): the same two files, unmodified (`assets/fonts/NotoSans-LICENSE.txt`,
//! SIL Open Font License 1.1; Medium is ParaCAD's Latin subset, 0.13 MB). The mockups ask for
//! semibold (600) titles; Medium is the heaviest face bundled, as in ParaCAD. egui's own fonts stay
//! behind them for the glyphs Noto Sans lacks and for monospace.

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};
use std::sync::Arc;

/// Noto Sans Regular 2.015, unmodified.
pub const NOTO_SANS: &[u8] = include_bytes!("../../assets/fonts/NotoSans-Regular.ttf");

/// Noto Sans Medium 2.015, cut down to Latin and signs.
pub const NOTO_SANS_MEDIUM: &[u8] = include_bytes!("../../assets/fonts/NotoSans-Medium-subset.ttf");

/// The family name of the medium weight (`FontFamily::Name`).
pub const MEDIUM: &str = "medium";

/// Noto Sans first for proportional text, egui's own fonts after it; the medium family is Noto
/// Sans Medium, then everything the proportional family falls back to.
pub fn definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "noto-sans".into(),
        Arc::new(FontData::from_static(NOTO_SANS)),
    );
    fonts.font_data.insert(
        "noto-sans-medium".into(),
        Arc::new(FontData::from_static(NOTO_SANS_MEDIUM)),
    );
    let proportional = fonts.families.entry(FontFamily::Proportional).or_default();
    proportional.insert(0, "noto-sans".into());
    let mut medium = vec!["noto-sans-medium".to_owned()];
    medium.extend(proportional.iter().cloned());
    fonts
        .families
        .insert(FontFamily::Name(MEDIUM.into()), medium);
    fonts
}

/// Give the context the fonts (they take effect at the start of the next pass).
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(definitions());
}

/// Whether the context has the medium family already.
pub fn has_weights(ctx: &egui::Context) -> bool {
    ctx.fonts(|f| {
        f.definitions()
            .families
            .contains_key(&FontFamily::Name(MEDIUM.into()))
    })
}
