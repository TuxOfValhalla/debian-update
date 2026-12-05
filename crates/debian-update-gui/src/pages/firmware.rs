//! Missing Firmware view for embedding in System Control Center / Doctor tabs.
//!
//! Displays kernel missing-firmware scan results in Norse Calm Glass style:
//! - Calm "All firmware loaded" state when kernel logs are readable and clean.
//! - Clear permission warning when kernel logs require `adm` / `systemd-journal` group access.
//! - One-click primary action to install mapped Debian `non-free-firmware` packages.
//!
//! Every colour comes from [`theme::Tokens`].

use std::collections::BTreeSet;

use eframe::egui::{Align, Id, Layout, Ui};

use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Access status for reading kernel firmware load messages (`dmesg` / `journalctl -k`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FirmwareLogAccess {
    /// Kernel log was readable and scanned cleanly.
    #[default]
    Readable,
    /// Current user lacks `adm` or `systemd-journal` group access to read kernel logs.
    PermissionDenied { detail: String },
    /// Kernel log tool was unavailable or returned an unexpected error.
    Unavailable { detail: String },
}

/// One missing firmware file reported by the Linux kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingFirmwareItem {
    /// Kernel-requested firmware path (e.g. `amdgpu/gc_11_0_0_mes.bin`).
    pub firmware_path: String,
    /// Kernel driver or subsystem that requested it (e.g. `amdgpu`, `iwlwifi`, `r8169`).
    pub driver: String,
    /// Mapped Debian `non-free-firmware` package name (e.g. `firmware-amd-graphics`), if known.
    pub suggested_package: Option<String>,
    /// Optional raw kernel log line for collapsed technical details.
    pub log_line: Option<String>,
}

/// Read-only view model rendered by [`show_firmware_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirmwarePageModel {
    /// Whether kernel logs could be read during the scan.
    pub log_access: FirmwareLogAccess,
    /// Missing firmware items discovered in the current boot's kernel log.
    pub missing: Vec<MissingFirmwareItem>,
    /// Optional running kernel release string (e.g. `6.12.22-amd64`).
    pub running_kernel: Option<String>,
}

impl FirmwarePageModel {
    /// Returns the deduplicated, sorted list of mapped Debian `non-free-firmware` packages.
    pub fn mapped_packages(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for item in &self.missing {
            if let Some(pkg) = &item.suggested_package {
                let trimmed = pkg.trim();
                if !trimmed.is_empty() {
                    set.insert(trimmed.to_owned());
                }
            }
        }
        set.into_iter().collect()
    }
}

/// Action intent returned by [`show_firmware_view`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirmwarePageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh kernel missing-firmware scan.
    Refresh,
    /// User clicked 1-click install for the mapped Debian `non-free-firmware` packages.
    InstallPackages(Vec<String>),
}

fn details_open(ui: &Ui, id: Id) -> bool {
    ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
}

fn toggle_details(ui: &Ui, id: Id, current: bool) {
    ui.data_mut(|d| d.insert_temp(id, !current));
}

fn help_spec(
    title: &str,
    plain_summary: &str,
    badges: &[&str],
    tech_detail: Option<&str>,
    related_command: Option<&str>,
) -> HelpCardSpec {
    HelpCardSpec {
        title: title.to_owned(),
        plain_summary: plain_summary.to_owned(),
        badges: badges.iter().map(|s| (*s).to_owned()).collect(),
        tech_detail: tech_detail.map(str::to_owned),
        related_command: related_command.map(str::to_owned),
    }
}

/// Renders the Missing Firmware view and returns any [`FirmwarePageAction`].
pub fn show_firmware_view(ui: &mut Ui, model: &FirmwarePageModel) -> FirmwarePageAction {
    let t = theme::tokens_of(ui);
    let mut action = FirmwarePageAction::None;

    ui.spacing_mut().item_spacing.y = space::LG;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::label_line(ui, "Missing Firmware", Txt::Title, t.text);
        if let Some(kernel) = &model.running_kernel
            && !kernel.trim().is_empty()
        {
            widgets::badge(ui, kernel, Tone::Neutral, None);
        }
        let refresh = widgets::button(ui, "Refresh", Some(Icon::Restart), Kind::Ghost, Size::Small);
        help_card::attach(
            &refresh,
            &help_spec(
                "Refresh firmware scan",
                "Re-scans the current boot's kernel log for missing firmware requests without modifying your system.",
                &["Read-only", "non-free-firmware"],
                Some("Inspects journalctl -k / dmesg for 'Direct firmware load ... failed' messages."),
                Some("journalctl -k -b | grep -i firmware"),
            ),
        );
        if refresh.clicked() {
            action = FirmwarePageAction::Refresh;
        }
    });

    match &model.log_access {
        FirmwareLogAccess::PermissionDenied { detail } => {
            widgets::notice(ui, Tone::Warn, Icon::Lock, |ui| {
                widgets::label(
                    ui,
                    "Kernel log access required",
                    Txt::Label,
                    t.text,
                );
                widgets::label(
                    ui,
                    "Reading kernel firmware messages requires membership in the adm or systemd-journal group. Open Account access to check your groups, or grant read access and log back in.",
                    Txt::Body,
                    t.text_muted,
                );
                if !detail.trim().is_empty() {
                    widgets::label(ui, detail, Txt::Mono, t.text_muted);
                }
            });
            return action;
        }
        FirmwareLogAccess::Unavailable { detail } => {
            widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
                widgets::label(ui, "Kernel log unavailable", Txt::Label, t.text);
                widgets::label(
                    ui,
                    if detail.trim().is_empty() {
                        "Could not read kernel firmware messages on this system."
                    } else {
                        detail.as_str()
                    },
                    Txt::Body,
                    t.text_muted,
                );
            });
            return action;
        }
        FirmwareLogAccess::Readable => {}
    }

    if model.missing.is_empty() {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                widgets::tile(ui, Icon::Ok, Tone::Neutral, true, size::TILE);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    widgets::badge(ui, "Verified clean", Tone::Ok, Some(Icon::Check));
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        widgets::label(ui, "All firmware loaded", Txt::Title, t.text);
                        widgets::label(
                            ui,
                            "The running Linux kernel reported no missing firmware files during this boot.",
                            Txt::Body,
                            t.text_muted,
                        );
                    });
                });
            });
        });
        return action;
    }

    let mapped_pkgs = model.mapped_packages();
    let already_installed_pkgs: Vec<String> = {
        let mut set = BTreeSet::new();
        for item in &model.missing {
            if item
                .suggested_package
                .as_deref()
                .is_none_or(|p| p.trim().is_empty())
            {
                set.insert(
                    debian_update_core::firmware::map_blob_to_package(&item.firmware_path)
                        .to_owned(),
                );
            }
        }
        set.into_iter().collect()
    };
    let count = model.missing.len();
    let (card_tone, card_title, summary) = if mapped_pkgs.is_empty() {
        (
            Tone::Neutral,
            "Firmware packages already installed",
            format!(
                "{count} kernel firmware request(s) were logged, while the matching Debian package(s) ({}) are already installed (commonly optional driver revision probes or pending a restart).",
                already_installed_pkgs.join(", ")
            ),
        )
    } else {
        (
            Tone::Warn,
            "Missing firmware detected",
            format!(
                "{count} missing firmware file(s) reported by the kernel. Mapped Debian non-free-firmware package(s): {}.",
                mapped_pkgs.join(", ")
            ),
        )
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Kernel, card_tone, true, size::TILE);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !mapped_pkgs.is_empty() {
                    let install_btn = widgets::button(
                        ui,
                        "Install missing firmware",
                        Some(Icon::Package),
                        Kind::Primary,
                        Size::Normal,
                    );
                    help_card::attach(
                        &install_btn,
                        &help_spec(
                            "Install mapped non-free-firmware packages",
                            "Installs the Debian non-free-firmware packages that provide the missing microcode files reported by the kernel.",
                            &["Debian", "non-free-firmware"],
                            Some(&format!("Packages: {}", mapped_pkgs.join(", "))),
                            Some(&format!("apt-get install {}", mapped_pkgs.join(" "))),
                        ),
                    );
                    if install_btn.clicked() {
                        action = FirmwarePageAction::InstallPackages(mapped_pkgs.clone());
                    }
                }
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, card_title, Txt::Title, t.text);
                    widgets::label(ui, summary, Txt::Body, t.text_muted);
                });
            });
        });
    });

    widgets::section_cap(ui, "Reported firmware requests", false);
    widgets::list(ui, false, |ui| {
        for (idx, item) in model.missing.iter().enumerate() {
            ui.push_id(("firmware-row", idx, &item.firmware_path), |ui| {
                widgets::row(
                    ui,
                    idx == 0,
                    false,
                    |ui| {
                        widgets::tile(ui, Icon::File, Tone::Neutral, true, size::TILE);
                    },
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            widgets::label(ui, &item.firmware_path, Txt::Mono, t.text);
                            widgets::label(
                                ui,
                                format!("Driver: {}", item.driver),
                                Txt::Small,
                                t.text_muted,
                            );
                            if let Some(line) = &item.log_line
                                && !line.trim().is_empty()
                            {
                                let exp_id =
                                    Id::unique(("firmware-log-details", idx, &item.firmware_path));
                                let open = details_open(ui, exp_id);
                                let exp_label = format!("Details ({})", item.firmware_path);
                                if widgets::expander(ui, &exp_label, open).clicked() {
                                    toggle_details(ui, exp_id, open);
                                }
                                if open {
                                    widgets::label(ui, line, Txt::Mono, t.text_muted);
                                }
                            }
                        });
                    },
                    |ui| {
                        if let Some(pkg) = &item.suggested_package
                            && !pkg.trim().is_empty()
                        {
                            widgets::badge(ui, pkg, Tone::Info, Some(Icon::Package));
                        } else {
                            let pkg = debian_update_core::firmware::map_blob_to_package(
                                &item.firmware_path,
                            );
                            let installed_badge = format!("{pkg} (installed)");
                            widgets::badge(ui, &installed_badge, Tone::Ok, Some(Icon::Check));
                        }
                    },
                );
            });
        }
    });

    action
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

    fn assert_all_controls_named<S>(h: &Harness<'_, S>) {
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
    fn firmware_clean_state_shows_all_firmware_loaded() {
        let model = FirmwarePageModel {
            log_access: FirmwareLogAccess::Readable,
            missing: Vec::new(),
            running_kernel: Some("6.12.22-amd64".to_owned()),
        };
        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui(move |ui| {
                let act = show_firmware_view(ui, &model);
                assert_eq!(act, FirmwarePageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_label("All firmware loaded").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Verified clean")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Install missing firmware")
                .is_none()
        );
    }

    #[test]
    fn firmware_permission_denied_shows_adm_journal_warning() {
        let model = FirmwarePageModel {
            log_access: FirmwareLogAccess::PermissionDenied {
                detail: "dmesg: read kernel buffer failed: Operation not permitted".to_owned(),
            },
            missing: Vec::new(),
            running_kernel: None,
        };
        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_firmware_view(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_label("Kernel log access required").is_some());
        assert!(h.query_by_label("All firmware loaded").is_none());
    }

    #[test]
    fn firmware_missing_items_dispatch_deduplicated_install_packages() {
        let model = FirmwarePageModel {
            log_access: FirmwareLogAccess::Readable,
            missing: vec![
                MissingFirmwareItem {
                    firmware_path: "amdgpu/gc_11_0_0_mes.bin".to_owned(),
                    driver: "amdgpu".to_owned(),
                    suggested_package: Some("firmware-amd-graphics".to_owned()),
                    log_line: Some("amdgpu: Direct firmware load for amdgpu/gc_11_0_0_mes.bin failed".to_owned()),
                },
                MissingFirmwareItem {
                    firmware_path: "amdgpu/gc_11_0_0_rlc.bin".to_owned(),
                    driver: "amdgpu".to_owned(),
                    suggested_package: Some("firmware-amd-graphics".to_owned()),
                    log_line: None,
                },
                MissingFirmwareItem {
                    firmware_path: "rtl_nic/rtl8125b-2.fw".to_owned(),
                    driver: "r8169".to_owned(),
                    suggested_package: Some("firmware-realtek".to_owned()),
                    log_line: None,
                },
            ],
            running_kernel: Some("6.12.22-amd64".to_owned()),
        };

        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui_state(
                move |ui, last: &mut FirmwarePageAction| {
                    let act = show_firmware_view(ui, &model);
                    if act != FirmwarePageAction::None {
                        *last = act;
                    }
                },
                FirmwarePageAction::None,
            );
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_label("amdgpu/gc_11_0_0_mes.bin").is_some());
        assert!(h.query_by_label("rtl_nic/rtl8125b-2.fw").is_some());

        h.get_by_role_and_label(Role::Button, "Install missing firmware")
            .click();
        h.run();
        assert_eq!(
            *h.state(),
            FirmwarePageAction::InstallPackages(vec![
                "firmware-amd-graphics".to_owned(),
                "firmware-realtek".to_owned(),
            ])
        );
    }

    #[test]
    fn firmware_already_installed_probes_render_calm_installed_badge_not_unmapped() {
        let model = FirmwarePageModel {
            log_access: FirmwareLogAccess::Readable,
            missing: vec![MissingFirmwareItem {
                firmware_path: "iwlwifi-ty-a0-gf-a0-89.ucode".to_owned(),
                driver: "iwlwifi".to_owned(),
                suggested_package: None,
                log_line: Some(
                    "iwlwifi: Direct firmware load for iwlwifi-ty-a0-gf-a0-89.ucode failed with error -2"
                        .to_owned(),
                ),
            }],
            running_kernel: Some("6.18.2-amd64".to_owned()),
        };

        let mut h = Harness::builder()
            .with_size([1000.0, 900.0])
            .build_ui(move |ui| {
                let act = show_firmware_view(ui, &model);
                assert_eq!(act, FirmwarePageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label("Firmware packages already installed")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "firmware-iwlwifi (installed)")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Unmapped").is_none(),
            "already-installed Debian firmware package must not render as Unmapped"
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Install missing firmware")
                .is_none()
        );
    }
}
