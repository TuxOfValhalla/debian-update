//! The three pages as golden images (egui_kittest, wgpu on lavapipe in the sid container), the
//! accessibility tree, the menu and the rule that the window is still at rest. The harness runs
//! the window as eframe does (`eframe::App::ui` on the root `Ui`, no margin).
//!
//! Update the images with `UPDATE_SNAPSHOTS=1 tools/container/sid.sh cargo test -p
//! debian-update-gui --test pages`; they live in `tests/snapshots/`.

use debian_update_gui::App;
use debian_update_gui::app::{DoctorTab, Page, ThemeChoice, UpdatesTab};
use debian_update_gui::model::Model;
use debian_update_gui::theme::{self, Look};
use debian_update_i18n::I18n;
use eframe::egui::Role;
use egui_kittest::kittest::{NodeT as _, Queryable as _};
use egui_kittest::{Harness, SnapshotResults};

const W: f32 = theme::size::WINDOW_W;
const H: f32 = theme::size::WINDOW_H;

fn app(page: Page, dark: bool, look: Look) -> App {
    let mut a = App::new(I18n::new("en"), Model::captured());
    a.page = page;
    a.settings.look = look;
    a.settings.theme = if dark {
        ThemeChoice::Dark
    } else {
        ThemeChoice::Light
    };
    a
}

fn harness(app: App, ppp: f32) -> Harness<'static, App> {
    let mut h = Harness::builder()
        .with_size([W, H])
        .with_pixels_per_point(ppp)
        .with_context_setup(theme::fonts::install)
        .wgpu()
        .build_eframe(move |_| app);
    h.run();
    h
}

fn name(page: Page) -> &'static str {
    match page {
        Page::Overview => "overview",
        Page::Updates => "updates_plan",
        Page::Settings => "settings",
        _ => "other",
    }
}

#[test]
fn the_three_pages_in_dark_and_light_at_1x() {
    let mut results = SnapshotResults::new();
    for page in [Page::Overview, Page::Updates, Page::Settings] {
        for dark in [true, false] {
            let mut h = harness(app(page, dark, Look::Frost), 1.0);
            let mode = if dark { "dark" } else { "light" };
            results.add(h.try_snapshot(format!("{}_{mode}_1x", name(page))));
        }
    }
    results.unwrap();
}

#[test]
fn the_overview_at_2x() {
    let mut results = SnapshotResults::new();
    for dark in [true, false] {
        let mut h = harness(app(Page::Overview, dark, Look::Frost), 2.0);
        let mode = if dark { "dark" } else { "light" };
        results.add(h.try_snapshot(format!("overview_{mode}_2x")));
    }
    results.unwrap();
}

#[test]
fn the_overview_in_every_other_pack() {
    let mut results = SnapshotResults::new();
    for (look, pack) in [
        (Look::Skifer, "skifer"),
        (Look::Sno, "sno"),
        (Look::Navy, "navy"),
        (Look::Rose, "rose"),
        (Look::Kontrast, "kontrast"),
    ] {
        for dark in [true, false] {
            let mut h = harness(app(Page::Overview, dark, look), 1.0);
            let mode = if dark { "dark" } else { "light" };
            results.add(h.try_snapshot(format!("overview_{pack}_{mode}_1x")));
        }
    }
    results.unwrap();
}

/// Every widget a user can act on has a role and a name, on every page (kittest's own check
/// runs too, after every `run`).
#[test]
fn every_control_has_a_role_and_a_name() {
    let interactive = [
        Role::Button,
        Role::CheckBox,
        Role::RadioButton,
        Role::ComboBox,
        Role::Tab,
        Role::Link,
        Role::TextInput,
    ];
    for page in [Page::Overview, Page::Updates, Page::Settings] {
        let h = harness(app(page, true, Look::Frost), 1.0);
        h.check_accessibility();
        let mut seen = 0;
        for node in h.root().children_recursive() {
            let n = node.accesskit_node();
            if interactive.contains(&n.role()) {
                seen += 1;
                let label = n.label().unwrap_or_default();
                assert!(
                    !label.trim().is_empty(),
                    "{page:?}: a {:?} without a name at {:?}",
                    n.role(),
                    n.raw_bounds()
                );
            }
        }
        // the menu alone has ten entries; each page adds its own controls
        assert!(seen >= 12, "{page:?}: only {seen} controls in the tree");
    }
}

#[test]
fn the_menu_opens_the_pages_and_power_tools_can_be_hidden() {
    let mut h = harness(app(Page::Overview, true, Look::Frost), 1.0);
    h.get_by_role_and_label(Role::Button, "Updates").click();
    h.run();
    assert_eq!(h.state().page, Page::Updates);
    h.get_by_role_and_label(Role::Tab, "Held back").click();
    h.run();
    assert_eq!(h.state().updates_tab, UpdatesTab::Held);
    h.get_by_role_and_label(Role::Button, "Settings").click();
    h.run();
    assert_eq!(h.state().page, Page::Settings);
    assert!(h.query_by_role_and_label(Role::Button, "Kernels").is_some());
    assert!(h.query_by_role_and_label(Role::Button, "Tools").is_some());
    h.get_by_role_and_label(Role::CheckBox, "Show power tools")
        .click();
    h.run();
    assert!(!h.state().settings.show_power_tools);
    assert!(h.query_by_role_and_label(Role::Button, "Kernels").is_none());
    assert!(h.query_by_role_and_label(Role::Button, "Tools").is_none());
    assert!(h.query_by_role_and_label(Role::Button, "Doctor").is_some());
}

#[test]
fn update_now_changes_nothing() {
    let mut h = harness(app(Page::Updates, true, Look::Frost), 1.0);
    let before = h.state().settings.clone();
    h.get_by_role_and_label(Role::Button, "Update now").click();
    h.run();
    assert_eq!(h.state().page, Page::Updates);
    assert_eq!(h.state().settings, before);
}

#[test]
fn the_style_pack_and_the_language_switch_at_once() {
    let mut h = harness(app(Page::Settings, true, Look::Frost), 1.0);
    for look in [Look::Navy, Look::Rose, Look::Kontrast] {
        h.state_mut().settings.look = look;
        h.run();
        assert_eq!(theme::tokens(&h.ctx).look, look);
    }
    h.state_mut().i18n = I18n::new("nb");
    h.run();
    assert!(
        h.query_by_role_and_label(Role::Button, "Innstillinger")
            .is_some()
    );
}

/// Zero cost at rest: once the window has settled, a frame asks for no other frame, and the
/// pages need only a few passes to settle.
#[test]
fn at_rest_nothing_asks_for_a_frame() {
    for page in [Page::Overview, Page::Updates, Page::Settings] {
        let mut h = Harness::builder()
            .with_size([W, H])
            .with_context_setup(theme::fonts::install)
            .build_eframe(|_| app(page, true, Look::Frost));
        let steps = h.run();
        assert!(steps <= 6, "{page:?}: {steps} steps to settle");
        h.step();
        assert!(
            !h.ctx.has_requested_repaint(),
            "{page:?}: a frame at rest asked for another"
        );
    }
}

#[test]
fn doctor_hub_renders_at_rest_and_navigates_with_back_bar() {
    let mut h = Harness::builder()
        .with_size([W, H])
        .with_context_setup(theme::fonts::install)
        .build_eframe(|_| app(Page::Tools, true, Look::Frost));
    let steps = h.run();
    assert!(steps <= 6, "Tools hub: {steps} steps to settle");
    h.check_accessibility();
    h.step();
    assert!(
        !h.ctx.has_requested_repaint(),
        "Tools hub: a frame at rest asked for another"
    );
    assert_eq!(h.state().doctor_tab, DoctorTab::Overview);

    h.get_by_role_and_label(Role::Link, "Firewall").click();
    h.run();
    assert_eq!(h.state().doctor_tab, DoctorTab::Firewall);
    assert!(
        h.query_by_role_and_label(Role::Button, "All tools")
            .is_some()
    );

    h.get_by_role_and_label(Role::Button, "All tools").click();
    h.run();
    assert_eq!(h.state().doctor_tab, DoctorTab::Overview);

    for (label, expected) in [
        ("Disks & Mounts", DoctorTab::Disks),
        ("Printers", DoctorTab::Printers),
        ("Snapshots & History", DoctorTab::Snapshots),
        ("Firmware", DoctorTab::Firmware),
    ] {
        h.get_by_role_and_label(Role::Link, label).click();
        h.run();
        assert_eq!(h.state().doctor_tab, expected);
        h.get_by_role_and_label(Role::Button, "All tools").click();
        h.run();
        assert_eq!(h.state().doctor_tab, DoctorTab::Overview);
    }

    // Bottom Doctor item opens pure RustGuard Health diagnostics directly (no hub, no back bar).
    h.get_by_role_and_label(Role::Button, "Doctor").click();
    h.run();
    assert_eq!(h.state().page, Page::Doctor);
    assert!(h.query_by_role_and_label(Role::Button, "All tools").is_none());
    assert!(h.query_by_role_and_label(Role::Button, "Ask agent").is_some());
}
