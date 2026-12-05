//! Doctor Hub 9-card landing page (Wave 16).
//!
//! Presents the 9 Doctor diagnostic and system areas as a responsive grid of
//! equal-height link cards. Each card shows a calm icon tile, concise human
//! title, one-line summary, status badge, and an attached contextual
//! [`HelpCardSpec`]. Decoupled from `app.rs` via [`DoctorHubTarget`].

use eframe::egui::{Align, Id, Layout, Ui};

use super::{body, head};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{Tokens, size, space};
use crate::widgets::{self, Tone, Txt};

/// Destination tab represented by a card on the Doctor Hub landing page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorHubTarget {
    Health,
    Sources,
    Conffiles,
    Firewall,
    Services,
    Groups,
    Multilib,
    Bootloader,
    AmdGraphics,
}

/// Data model for one card on the Doctor Hub landing page.
#[derive(Debug, Clone)]
pub struct DoctorHubCard {
    pub target: DoctorHubTarget,
    pub icon: Icon,
    pub title: String,
    pub subtitle: String,
    pub status_label: String,
    pub tone: Tone,
    pub help: HelpCardSpec,
}

/// Destination tab represented by a card on the 12-card System Control Center landing page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemHubTarget {
    Health,
    Sources,
    Conffiles,
    Disks,
    Printers,
    Snapshots,
    Firmware,
    Firewall,
    Services,
    Groups,
    Multilib,
    Bootloader,
    AmdGraphics,
}

impl From<DoctorHubTarget> for SystemHubTarget {
    fn from(target: DoctorHubTarget) -> Self {
        match target {
            DoctorHubTarget::Health => Self::Health,
            DoctorHubTarget::Sources => Self::Sources,
            DoctorHubTarget::Conffiles => Self::Conffiles,
            DoctorHubTarget::Firewall => Self::Firewall,
            DoctorHubTarget::Services => Self::Services,
            DoctorHubTarget::Groups => Self::Groups,
            DoctorHubTarget::Multilib => Self::Multilib,
            DoctorHubTarget::Bootloader => Self::Bootloader,
            DoctorHubTarget::AmdGraphics => Self::AmdGraphics,
        }
    }
}

/// Data model for one card on the 12-card System Control Center landing page.
#[derive(Debug, Clone)]
pub struct SystemHubCard {
    pub target: SystemHubTarget,
    pub icon: Icon,
    pub title: String,
    pub subtitle: String,
    pub status_label: String,
    pub tone: Tone,
    pub help: HelpCardSpec,
}

/// Minimum card height so rows look balanced even with short subtitles.
const HUB_CARD_MIN_H: f32 = 112.0;

struct CardView<'a, T: Copy> {
    target: T,
    icon: Icon,
    title: &'a str,
    subtitle: &'a str,
    status_label: &'a str,
    tone: Tone,
    help: &'a HelpCardSpec,
}

fn show_hub_grid<T: Copy>(
    ui: &mut Ui,
    scroll_id: &str,
    title: &str,
    subtitle: &str,
    cards: &[CardView<'_, T>],
    t: &Tokens,
) -> Option<T> {
    let sub = (!subtitle.is_empty()).then_some(subtitle);
    head(ui, title, sub, |_ui| {});

    let mut clicked = None;

    body(ui, scroll_id, |ui| {
        if cards.is_empty() {
            return;
        }

        let avail = ui.available_width();
        let cols = if avail >= 720.0 {
            3
        } else if avail >= 460.0 {
            2
        } else {
            1
        };

        for (row_idx, row_cards) in cards.chunks(cols).enumerate() {
            widgets::equal_row(
                ui,
                Id::unique((scroll_id, "row", row_idx, cols)),
                cols,
                |ui, col_idx, h| {
                    let Some(card) = row_cards.get(col_idx) else {
                        return;
                    };
                    let min_h = h.max(HUB_CARD_MIN_H);
                    let card_resp = widgets::link_card(
                        ui,
                        Id::unique((scroll_id, "card", row_idx, col_idx)),
                        card.title,
                        min_h,
                        |ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = space::MD;
                                ui.horizontal(|ui| {
                                    let tile_tone = match card.tone {
                                        Tone::Warn | Tone::Bad => card.tone,
                                        _ => Tone::Neutral,
                                    };
                                    widgets::tile(ui, card.icon, tile_tone, true, size::TILE);
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if !card.status_label.is_empty() {
                                            let badge_tone = match card.tone {
                                                Tone::Accent => Tone::Neutral,
                                                other => other,
                                            };
                                            widgets::badge(ui, card.status_label, badge_tone, None);
                                        }
                                    });
                                });
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = space::XS;
                                    widgets::label(ui, card.title, Txt::Title, t.text);
                                    widgets::label(ui, card.subtitle, Txt::Small, t.text_muted);
                                });
                            });
                        },
                    );
                    help_card::attach(&card_resp, card.help);
                    if card_resp.clicked() {
                        clicked = Some(card.target);
                    }
                },
            );
        }
    });

    clicked
}

/// Renders the Doctor Hub 9-card landing page and returns the clicked target, if any.
pub fn show_doctor_hub(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    cards: &[DoctorHubCard],
    t: &Tokens,
) -> Option<DoctorHubTarget> {
    let views: Vec<CardView<'_, DoctorHubTarget>> = cards
        .iter()
        .map(|c| CardView {
            target: c.target,
            icon: c.icon,
            title: &c.title,
            subtitle: &c.subtitle,
            status_label: &c.status_label,
            tone: c.tone,
            help: &c.help,
        })
        .collect();
    show_hub_grid(ui, "doctor-hub", title, subtitle, &views, t)
}

/// Renders the 12-card System Control Center landing page and returns the clicked target, if any.
pub fn show_system_hub(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    cards: &[SystemHubCard],
    t: &Tokens,
) -> Option<SystemHubTarget> {
    let views: Vec<CardView<'_, SystemHubTarget>> = cards
        .iter()
        .map(|c| CardView {
            target: c.target,
            icon: c.icon,
            title: &c.title,
            subtitle: &c.subtitle,
            status_label: &c.status_label,
            tone: c.tone,
            help: &c.help,
        })
        .collect();
    show_hub_grid(ui, "system-hub", title, subtitle, &views, t)
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme;
    use eframe::egui::{Event, Modifiers, PointerButton, Role};
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

    fn sample_nine_cards() -> Vec<DoctorHubCard> {
        let specs = [
            (
                DoctorHubTarget::Health,
                Icon::Doctor,
                "System health",
                "Check sound, packages, and services.",
                "Healthy",
                Tone::Ok,
            ),
            (
                DoctorHubTarget::Sources,
                Icon::Globe,
                "Software sources",
                "Review where Debian updates come from.",
                "Clean",
                Tone::Ok,
            ),
            (
                DoctorHubTarget::Conffiles,
                Icon::File,
                "Configuration files",
                "Compare saved settings from updates.",
                "0 pending",
                Tone::Neutral,
            ),
            (
                DoctorHubTarget::Firewall,
                Icon::Shield,
                "Firewall",
                "Inspect incoming network protection.",
                "Active",
                Tone::Ok,
            ),
            (
                DoctorHubTarget::Services,
                Icon::Settings,
                "Services",
                "Check background system units.",
                "All running",
                Tone::Ok,
            ),
            (
                DoctorHubTarget::Groups,
                Icon::Lock,
                "Account access",
                "Verify administrator and device groups.",
                "Ready",
                Tone::Info,
            ),
            (
                DoctorHubTarget::Multilib,
                Icon::Layers,
                "32-bit compatibility",
                "Inspect multi-architecture support.",
                "Enabled",
                Tone::Info,
            ),
            (
                DoctorHubTarget::Bootloader,
                Icon::Disk,
                "Boot and startup",
                "Inspect boot entries and kernels.",
                "GRUB",
                Tone::Neutral,
            ),
            (
                DoctorHubTarget::AmdGraphics,
                Icon::Gpu,
                "AMD graphics",
                "Check Mesa drivers and firmware.",
                "Detected",
                Tone::Accent,
            ),
        ];

        specs
            .into_iter()
            .map(
                |(target, icon, title, subtitle, status_label, tone)| DoctorHubCard {
                    target,
                    icon,
                    title: title.to_owned(),
                    subtitle: subtitle.to_owned(),
                    status_label: status_label.to_owned(),
                    tone,
                    help: HelpCardSpec {
                        title: format!("{title} help"),
                        plain_summary: subtitle.to_owned(),
                        badges: vec![status_label.to_owned()],
                        tech_detail: Some(format!("Opens the {title} diagnostic view.")),
                        related_command: None,
                    },
                },
            )
            .collect()
    }

    fn assert_all_controls_named(h: &Harness<'_, ()>) {
        let interactive = [
            Role::Button,
            Role::CheckBox,
            Role::RadioButton,
            Role::ComboBox,
            Role::Tab,
            Role::Link,
            Role::TextInput,
        ];
        for node in h.root().children_recursive() {
            let n = node.accesskit_node();
            if interactive.contains(&n.role()) {
                let label = n.label().unwrap_or_default();
                assert!(
                    !label.trim().is_empty(),
                    "control {:?} missing accessible label",
                    n.role()
                );
            }
        }
    }

    #[test]
    fn doctor_hub_renders_nine_cards_with_accessible_links() {
        let cards = sample_nine_cards();

        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui(move |ui| {
                let t = theme::tokens_of(ui);
                let clicked = show_doctor_hub(
                    ui,
                    "Doctor",
                    "Pick an area to inspect. Nothing is changed by looking.",
                    &cards,
                    &t,
                );
                assert_eq!(clicked, None);
            });
        h.run();
        assert_all_controls_named(&h);

        for card in sample_nine_cards() {
            assert!(
                h.query_by_role_and_label(Role::Link, &card.title).is_some(),
                "missing card link for {}",
                card.title
            );
            assert!(
                h.query_by_role_and_label(Role::Label, &card.status_label)
                    .is_some(),
                "missing status badge for {}",
                card.title
            );
        }
    }

    #[test]
    fn doctor_hub_clicking_card_returns_target() {
        let cards = sample_nine_cards();
        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui_state(
                move |ui, selected: &mut Option<DoctorHubTarget>| {
                    let t = theme::tokens_of(ui);
                    if let Some(target) =
                        show_doctor_hub(ui, "Doctor", "Pick an area to inspect.", &cards, &t)
                    {
                        *selected = Some(target);
                    }
                },
                None,
            );
        h.run();

        h.get_by_role_and_label(Role::Link, "Firewall").click();
        h.run();
        assert_eq!(*h.state(), Some(DoctorHubTarget::Firewall));
    }

    #[test]
    fn doctor_hub_middle_click_opens_help_card() {
        let cards = sample_nine_cards();
        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui(move |ui| {
                let ctx = ui.ctx().clone();
                let t = theme::tokens_of(ui);
                let _ = show_doctor_hub(ui, "Doctor", "Pick an area to inspect.", &cards, &t);
                let _ = help_card::show_active(&ctx, &t, true);
            });
        h.run();
        assert!(!help_card::is_open(&h.ctx));

        let center = h
            .get_by_role_and_label(Role::Link, "Software sources")
            .rect()
            .center();
        h.input_mut().events.push(Event::PointerMoved(center));
        h.input_mut().events.push(Event::PointerButton {
            pos: center,
            button: PointerButton::Middle,
            pressed: true,
            modifiers: Modifiers::NONE,
        });
        h.input_mut().events.push(Event::PointerButton {
            pos: center,
            button: PointerButton::Middle,
            pressed: false,
            modifiers: Modifiers::NONE,
        });
        h.run();

        assert!(help_card::is_open(&h.ctx));
        assert!(h.query_by_label("Software sources help").is_some());
    }

    fn sample_twelve_cards() -> Vec<SystemHubCard> {
        let specs = [
            (
                SystemHubTarget::Bootloader,
                Icon::Disk,
                "Boot and startup",
                "Inspect boot entries and kernels.",
                "GRUB",
                Tone::Neutral,
            ),
            (
                SystemHubTarget::Disks,
                Icon::Disk,
                "Disks & mounts",
                "Attach data drives with boot-safe nofail defaults.",
                "Ready",
                Tone::Info,
            ),
            (
                SystemHubTarget::Printers,
                Icon::Printer,
                "Printers",
                "Set up CUPS driverless printing and manage queues.",
                "Ready",
                Tone::Ok,
            ),
            (
                SystemHubTarget::Snapshots,
                Icon::Layers,
                "Snapshots & history",
                "Inspect Snapper snapshots and APT transactions.",
                "80snapper",
                Tone::Ok,
            ),
            (
                SystemHubTarget::Firmware,
                Icon::Kernel,
                "Missing firmware",
                "Scan kernel logs for missing hardware microcode.",
                "All loaded",
                Tone::Ok,
            ),
            (
                SystemHubTarget::Firewall,
                Icon::Shield,
                "Firewall",
                "Inspect incoming network protection.",
                "Active",
                Tone::Ok,
            ),
            (
                SystemHubTarget::Services,
                Icon::Settings,
                "Services",
                "Check background system units.",
                "All running",
                Tone::Ok,
            ),
            (
                SystemHubTarget::Groups,
                Icon::Lock,
                "Account access",
                "Verify administrator and device groups.",
                "Ready",
                Tone::Info,
            ),
            (
                SystemHubTarget::Multilib,
                Icon::Layers,
                "32-bit compatibility",
                "Inspect multi-architecture support.",
                "Enabled",
                Tone::Info,
            ),
            (
                SystemHubTarget::Sources,
                Icon::Globe,
                "Software sources",
                "Review where Debian updates come from.",
                "Clean",
                Tone::Ok,
            ),
            (
                SystemHubTarget::Conffiles,
                Icon::File,
                "Configuration files",
                "Compare saved settings from updates.",
                "0 pending",
                Tone::Neutral,
            ),
            (
                SystemHubTarget::AmdGraphics,
                Icon::Gpu,
                "AMD graphics",
                "Check Mesa drivers and firmware.",
                "Detected",
                Tone::Accent,
            ),
        ];

        specs
            .into_iter()
            .map(
                |(target, icon, title, subtitle, status_label, tone)| SystemHubCard {
                    target,
                    icon,
                    title: title.to_owned(),
                    subtitle: subtitle.to_owned(),
                    status_label: status_label.to_owned(),
                    tone,
                    help: HelpCardSpec {
                        title: format!("{title} help"),
                        plain_summary: subtitle.to_owned(),
                        badges: vec![status_label.to_owned()],
                        tech_detail: Some(format!("Opens the {title} view.")),
                        related_command: None,
                    },
                },
            )
            .collect()
    }

    #[test]
    fn system_hub_renders_twelve_cards_and_dispatches_new_targets() {
        let cards = sample_twelve_cards();
        let mut h = Harness::builder()
            .with_size([1000.0, 1200.0])
            .build_ui_state(
                move |ui, selected: &mut Option<SystemHubTarget>| {
                    let t = theme::tokens_of(ui);
                    if let Some(target) = show_system_hub(
                        ui,
                        "System Control Center",
                        "Inspect hardware, storage, snapshots, and system services.",
                        &cards,
                        &t,
                    ) {
                        *selected = Some(target);
                    }
                },
                None,
            );
        h.run();

        // Check every interactive control is named.
        let interactive = [
            Role::Button,
            Role::CheckBox,
            Role::RadioButton,
            Role::ComboBox,
            Role::Tab,
            Role::Link,
            Role::TextInput,
        ];
        for node in h.root().children_recursive() {
            let n = node.accesskit_node();
            if interactive.contains(&n.role()) {
                let label = n.label().unwrap_or_default();
                assert!(
                    !label.trim().is_empty(),
                    "control {:?} missing accessible label",
                    n.role()
                );
            }
        }

        for card in sample_twelve_cards() {
            assert!(
                h.query_by_role_and_label(Role::Link, &card.title).is_some(),
                "missing 12-card link for {}",
                card.title
            );
        }

        h.get_by_role_and_label(Role::Link, "Disks & mounts").click();
        h.run();
        assert_eq!(*h.state(), Some(SystemHubTarget::Disks));

        h.get_by_role_and_label(Role::Link, "Snapshots & history")
            .click();
        h.run();
        assert_eq!(*h.state(), Some(SystemHubTarget::Snapshots));

        h.get_by_role_and_label(Role::Link, "Missing firmware")
            .click();
        h.run();
        assert_eq!(*h.state(), Some(SystemHubTarget::Firmware));

        h.get_by_role_and_label(Role::Link, "Printers").click();
        h.run();
        assert_eq!(*h.state(), Some(SystemHubTarget::Printers));
    }

    #[test]
    fn owned_yast_pages_contain_only_ascii_characters() {
        let sources = [
            ("sysadmin.rs", include_str!("sysadmin.rs")),
            ("firmware.rs", include_str!("firmware.rs")),
            ("snapshots.rs", include_str!("snapshots.rs")),
            ("sources.rs", include_str!("sources.rs")),
            ("doctor.rs", include_str!("doctor.rs")),
            ("doctor_hub.rs", include_str!("doctor_hub.rs")),
            ("printers.rs", include_str!("printers.rs")),
        ];
        for (name, src) in sources {
            assert!(
                src.is_ascii(),
                "YaST/Doctor GUI page {name} must remain strictly ASCII to avoid missing font glyph panics"
            );
        }
    }
}
