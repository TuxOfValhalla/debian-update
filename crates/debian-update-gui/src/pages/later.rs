//! The menu entries whose pages come with later tasks (`docs/research/gui/README.md` §13): the
//! page says which task brings it, and nothing else.

use debian_update_i18n::Key;
use eframe::egui::Ui;

use super::{body, head};
use crate::app::{App, Page};
use crate::icons::Icon;
use crate::theme;
use crate::widgets::{self, Tone, Txt};

/// The task that brings a page (all 10 sidebar pages are now wired in `App`).
pub fn task(page: Page) -> &'static str {
    match page {
        Page::Software => "D99",
        Page::Nvidia => "D97",
        Page::Curated | Page::AppImages => "D98",
        Page::Tweaks => "D101",
        Page::Kernels => "D96",
        Page::Tools | Page::Doctor => "D102",
        Page::Overview | Page::Updates | Page::Settings => "D84",
    }
}

pub fn show(ui: &mut Ui, app: &mut App, page: Page) {
    let t = theme::tokens_of(ui);
    head(ui, app.tr(page.key()), None, |_| {});
    let s = app.i18n.fmt(Key::GUI_PAGE_LATER, &[("task", &task(page))]);
    body(ui, "later", |ui| {
        widgets::notice(ui, Tone::Neutral, Icon::Info, |ui| {
            widgets::label(ui, &s, Txt::Body, t.text_muted);
        });
    });
}
