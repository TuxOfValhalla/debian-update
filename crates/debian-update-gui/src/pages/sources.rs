//! Read-only Software Sources page (System: software sources).
//!
//! Displays detected Debian suites, diagnostic findings from
//! [`debian_update_core::sources::SourcesReport`], and configured APT source entries.
//! Strictly read-only: interactive controls only return [`SourcesPageAction`] intent values
//! and never execute commands or modify files. Every colour comes from [`theme::Tokens`].

use debian_update_core::distro::DistroProfile;
use debian_update_core::shield::{self, AptModernizeSourcesWrite, ShieldVerdict};
use debian_update_core::sources::{
    FindingKind, FindingSeverity, RepoType, SourceEntry, SourceFinding, SourceFormat, SourcesReport,
};
use eframe::egui::{Frame, Id, Margin, Stroke, Ui};

use super::{body, head};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::paint::corner;
use crate::theme::{self, Tokens, radius, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Intent returned by [`show_sources_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourcesPageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only inspection of APT sources.
    Refresh,
    /// User requested modernizing legacy `.list` files to deb822 `.sources` format.
    ModernizeSourcesRequested,
}

/// Renders the read-only Software Sources page.
pub fn show_sources_page(ui: &mut Ui, report: &SourcesReport) -> SourcesPageAction {
    show_sources_page_with_profile(ui, report, None)
}

/// Renders the read-only Software Sources page with [`DistroProfile`] RustGuard gating.
pub fn show_sources_page_with_profile(
    ui: &mut Ui,
    report: &SourcesReport,
    profile: Option<&DistroProfile>,
) -> SourcesPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = SourcesPageAction::None;

    let subtitle = match profile {
        Some(p) if !p.kind.is_pure_debian() => i18n.fmt(
            Key::GUI_SRC_SUB_DISTRO,
            &[("distro", &p.kind.display_name())],
        ),
        _ => i18n.get(Key::GUI_SRC_SUB_DEBIAN).to_owned(),
    };

    head(
        ui,
        i18n.get(Key::GUI_SRC_TITLE),
        Some(subtitle.as_str()),
        |ui| {
            let refresh = widgets::button(
                ui,
                i18n.get(Key::GUI_COMMON_REFRESH),
                Some(Icon::Restart),
                Kind::Ghost,
                Size::Small,
            );
            help_card::attach(
                &refresh,
                &HelpCardSpec {
                    title: "Refresh software sources".to_owned(),
                    plain_summary:
                        "Re-reads your APT repository configuration without changing any files."
                            .to_owned(),
                    badges: vec!["Read-only".to_owned()],
                    tech_detail: Some(
                        "Inspects /etc/apt/sources.list and /etc/apt/sources.list.d/.".to_owned(),
                    ),
                    related_command: None,
                },
            );
            if refresh.clicked() {
                action = SourcesPageAction::Refresh;
            }
        },
    );

    body(ui, "sources-page", |ui| {
        show_detected_suites(ui, report, profile, &t);

        if has_legacy_sources(report) {
            let modernize_verdict = profile.map(shield::evaluate_shield::<AptModernizeSourcesWrite>);
            if let Some(ShieldVerdict::HardBlock {
                reason,
                recommended_alternative,
                ..
            }) = modernize_verdict.as_ref()
            {
                show_modernize_blocked_guidance(
                    ui,
                    reason,
                    *recommended_alternative,
                    &t,
                );
            } else if let Some(ShieldVerdict::Hide { reason }) = modernize_verdict.as_ref() {
                show_modernize_blocked_guidance(ui, reason, None, &t);
            } else if show_modernize_notice(ui, &t) {
                action = SourcesPageAction::ModernizeSourcesRequested;
            }
        }

        show_findings(ui, &report.findings, &t);
        show_entries(ui, &report.entries, &t);
    });

    action
}

fn has_legacy_sources(report: &SourcesReport) -> bool {
    report
        .entries
        .iter()
        .any(|e| e.enabled && e.format == SourceFormat::OneLine)
        || report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::LegacyFormat)
}

fn show_detected_suites(
    ui: &mut Ui,
    report: &SourcesReport,
    profile: Option<&DistroProfile>,
    t: &Tokens,
) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let is_ubuntu_family =
        profile.is_some_and(|p| p.kind.is_ubuntu_family() || p.base.is_ubuntu_base());
    let cap_title = if is_ubuntu_family {
        i18n.get(Key::GUI_SRC_CAP_UBUNTU)
    } else if profile.is_some_and(|p| !p.kind.is_pure_debian()) {
        i18n.get(Key::GUI_SRC_CAP_DISTRO)
    } else {
        i18n.get(Key::GUI_SRC_CAP_DEBIAN)
    };
    let card_title = if is_ubuntu_family {
        i18n.get(Key::GUI_SRC_CARD_UBUNTU)
    } else if profile.is_some_and(|p| !p.kind.is_pure_debian()) {
        i18n.get(Key::GUI_SRC_CARD_DISTRO)
    } else {
        i18n.get(Key::GUI_SRC_CARD_DEBIAN)
    };
    let empty_msg = if is_ubuntu_family {
        i18n.get(Key::GUI_SRC_EMPTY_UBUNTU)
    } else if profile.is_some_and(|p| !p.kind.is_pure_debian()) {
        i18n.get(Key::GUI_SRC_EMPTY_DISTRO)
    } else {
        i18n.get(Key::GUI_SRC_EMPTY_DEBIAN)
    };
    let suites = report.detected_suites();

    widgets::section_cap(ui, cap_title, true);

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(
                ui,
                Icon::Globe,
                Tone::Neutral,
                true,
                crate::theme::size::TILE,
            );
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                widgets::label(ui, card_title, Txt::Title, t.text);
                if suites.is_empty() {
                    widgets::label(ui, empty_msg, Txt::Body, t.text_muted);
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        for suite in suites {
                            widgets::badge(ui, suite, Tone::Neutral, None);
                        }
                    });
                }
            });
        });
    });
}

fn show_modernize_blocked_guidance(
    ui: &mut Ui,
    reason: &str,
    native_tool: Option<&str>,
    t: &Tokens,
) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::XS;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;
            widgets::label_line(
                ui,
                i18n.get(Key::GUI_SRC_MANAGED_BY_DISTRO),
                Txt::Label,
                t.text,
            );
            if let Some(tool) = native_tool {
                widgets::badge(ui, tool, Tone::Neutral, None);
            }
        });
        widgets::label(ui, reason, Txt::Small, t.text_muted);
        if let Some(tool) = native_tool {
            widgets::label(
                ui,
                i18n.fmt(Key::GUI_SRC_USE_NATIVE_TOOL, &[("tool", &tool)]),
                Txt::Small,
                t.text_muted,
            );
        }
    });
}

fn show_modernize_notice(ui: &mut Ui, t: &Tokens) -> bool {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let mut requested = false;
    widgets::notice(ui, Tone::Info, Icon::Info, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        widgets::label(
            ui,
            i18n.get(Key::GUI_SRC_MODERNIZE_TITLE),
            Txt::Label,
            t.text,
        );
        widgets::label(
            ui,
            i18n.get(Key::GUI_SRC_MODERNIZE_SUB),
            Txt::Small,
            t.text_muted,
        );
        let resp = widgets::button(
            ui,
            i18n.get(Key::GUI_SRC_MODERNIZE_BTN),
            Some(Icon::Lock),
            Kind::Normal,
            Size::Small,
        );
        help_card::attach(
            &resp,
            &HelpCardSpec {
                title: i18n.get(Key::GUI_SRC_MODERNIZE_BTN).to_owned(),
                plain_summary: "Converts older .list repository files into Debian's deb822 .sources format with administrator approval.".to_owned(),
                badges: vec![i18n.get(Key::GUI_DOCTOR_ADMIN_REQUIRED).to_owned()],
                tech_detail: Some(
                    "Migrates one-line /etc/apt/sources.list(.d/*.list) entries to deb822 .sources files.".to_owned(),
                ),
                related_command: Some("apt modernize-sources".to_owned()),
            },
        );
        if resp.clicked() {
            requested = true;
        }
    });
    requested
}

fn severity_badge(ui: &Ui, sev: FindingSeverity) -> (&'static str, Tone, Option<Icon>) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match sev {
        FindingSeverity::Error => (i18n.get(Key::GUI_SRC_SEV_ERROR), Tone::Bad, Some(Icon::Bug)),
        FindingSeverity::Warning => (i18n.get(Key::GUI_SRC_SEV_WARNING), Tone::Warn, None),
        FindingSeverity::Info => (i18n.get(Key::GUI_DOCTOR_BADGE_INFO), Tone::Info, Some(Icon::Info)),
    }
}

fn kind_label(ui: &Ui, kind: FindingKind) -> &'static str {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match kind {
        FindingKind::MixedSuites => i18n.get(Key::GUI_SRC_KIND_MIXED),
        FindingKind::UbuntuReleaseOnDebian => i18n.get(Key::GUI_SRC_KIND_UBUNTU_ON_DEB),
        FindingKind::UbuntuPpa => i18n.get(Key::GUI_SRC_KIND_PPA),
        FindingKind::BackportsOnTestingOrSid => i18n.get(Key::GUI_SRC_KIND_BACKPORTS),
        FindingKind::MissingNonFreeFirmware => i18n.get(Key::GUI_SRC_KIND_NO_FW),
        FindingKind::InsecureRepo => i18n.get(Key::GUI_SRC_KIND_INSECURE),
        FindingKind::LegacyFormat => i18n.get(Key::GUI_SRC_KIND_LEGACY),
        FindingKind::UnreadableOrMalformed => i18n.get(Key::GUI_SRC_KIND_UNREADABLE),
    }
}

fn show_findings(ui: &mut Ui, findings: &[SourceFinding], t: &Tokens) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    widgets::section_cap(ui, i18n.get(Key::GUI_SRC_DIAG_CAP), false);

    if findings.is_empty() {
        widgets::notice(ui, Tone::Ok, Icon::Ok, |ui| {
            widgets::label(ui, i18n.get(Key::GUI_SRC_DIAG_EMPTY), Txt::Body, t.text);
        });
        return;
    }

    for (idx, finding) in findings.iter().enumerate() {
        ui.push_id(("source-finding", idx), |ui| {
            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                let (sev_text, sev_tone, sev_icon) = severity_badge(ui, finding.severity);
                let kind_text = kind_label(ui, finding.kind);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::badge(ui, sev_text, sev_tone, sev_icon);
                    widgets::badge(ui, kind_text, Tone::Neutral, None);
                });
                widgets::label(ui, &finding.summary, Txt::Body, t.text);

                let has_tech = finding.source_path.is_some() || !finding.detail.is_empty();
                if has_tech {
                    let open_key = Id::unique(("source-finding-details", idx));
                    let mut open = ui
                        .ctx()
                        .data(|d| d.get_temp::<bool>(open_key))
                        .unwrap_or(false);
                    let exp = widgets::expander(ui, i18n.get(Key::GUI_HELP_CARD_TECH_DETAILS), open);
                    let mut tech_lines = Vec::new();
                    if let Some(path) = &finding.source_path {
                        tech_lines.push(format!("File: {}", path.display()));
                    }
                    if !finding.detail.is_empty() {
                        tech_lines.push(finding.detail.clone());
                    }
                    help_card::attach(
                        &exp,
                        &HelpCardSpec {
                            title: kind_text.to_owned(),
                            plain_summary: finding.summary.clone(),
                            badges: vec![sev_text.to_owned()],
                            tech_detail: Some(tech_lines.join("\n")),
                            related_command: None,
                        },
                    );
                    if exp.clicked() {
                        open = !open;
                        ui.ctx().data_mut(|d| d.insert_temp(open_key, open));
                    }
                    if open {
                        Frame::new()
                            .fill(t.well)
                            .stroke(Stroke::new(t.line, t.border))
                            .corner_radius(corner(t.r(radius::MD)))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = space::XS;
                                if let Some(path) = &finding.source_path {
                                    widgets::label(
                                        ui,
                                        path.display().to_string(),
                                        Txt::Mono,
                                        t.text_muted,
                                    );
                                }
                                if !finding.detail.is_empty() {
                                    widgets::label(ui, &finding.detail, Txt::Small, t.text_muted);
                                }
                            });
                    }
                }
            });
        });
    }
}

fn format_badge(fmt: SourceFormat) -> (&'static str, Tone) {
    match fmt {
        SourceFormat::Deb822 => (".sources", Tone::Neutral),
        SourceFormat::OneLine => (".list", Tone::Warn),
    }
}

fn format_signed_by(signed_by: Option<&str>) -> String {
    match signed_by {
        Some(sb) if sb.contains("BEGIN PGP PUBLIC KEY BLOCK") => {
            "Signed-By: inline PGP public key".to_owned()
        }
        Some(sb) if !sb.trim().is_empty() => format!("Signed-By: {}", sb.trim()),
        _ => "Signed-By: default APT keyring".to_owned(),
    }
}

fn format_types(types: &[RepoType]) -> String {
    types
        .iter()
        .map(|ty| match ty {
            RepoType::Deb => "deb",
            RepoType::DebSrc => "deb-src",
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn show_entries(ui: &mut Ui, entries: &[SourceEntry], t: &Tokens) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    widgets::section_cap(ui, i18n.get(Key::GUI_SRC_ENTRIES_CAP), false);

    if entries.is_empty() {
        widgets::notice(ui, Tone::Info, Icon::File, |ui| {
            widgets::label(
                ui,
                i18n.get(Key::GUI_SRC_ENTRIES_EMPTY),
                Txt::Body,
                t.text_muted,
            );
        });
        return;
    }

    widgets::list(ui, false, |ui| {
        for (idx, entry) in entries.iter().enumerate() {
            ui.push_id(("source-entry-row", idx, &entry.path), |ui| {
                let (fmt_label, fmt_tone) = format_badge(entry.format);
                let types_str = format_types(&entry.types);
                let uris_str = entry.uris.join(", ");
                let suites_str = entry.suites.join(", ");
                let comps_str = if entry.components.is_empty() {
                    i18n.get(Key::GUI_SRC_FLAT_REPO).to_owned()
                } else {
                    entry.components.join(", ")
                };
                let signed_by_str = format_signed_by(entry.signed_by.as_deref());
                let display_name = entry
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map_or_else(|| entry.path.display().to_string(), ToOwned::to_owned);
                widgets::row(
                    ui,
                    idx == 0,
                    false,
                    |ui| {
                        widgets::tile(
                            ui,
                            Icon::Package,
                            Tone::Neutral,
                            false,
                            crate::theme::size::TILE,
                        );
                    },
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = space::MD;
                                widgets::label_line(ui, &display_name, Txt::Label, t.text);
                                if entry.enabled {
                                    widgets::badge(ui, i18n.get(Key::GUI_SRC_ENABLED), Tone::Ok, None);
                                } else {
                                    widgets::badge(
                                        ui,
                                        i18n.get(Key::GUI_COMMON_DISABLED),
                                        Tone::Neutral,
                                        None,
                                    );
                                }
                                widgets::badge(ui, fmt_label, fmt_tone, None);
                                if !types_str.is_empty() {
                                    widgets::badge(ui, &types_str, Tone::Neutral, None);
                                }
                                if entry.has_explicit_insecure_option() {
                                    widgets::badge(
                                        ui,
                                        i18n.get(Key::GUI_SRC_KIND_INSECURE),
                                        Tone::Warn,
                                        None,
                                    );
                                }
                            });
                            if !suites_str.is_empty() {
                                widgets::label(
                                    ui,
                                    i18n.fmt(Key::GUI_SRC_SUITES_LINE, &[("suites", &suites_str)]),
                                    Txt::Small,
                                    t.text_muted,
                                );
                            }
                            let open_key = Id::unique(("source-entry-details", idx, &entry.path));
                            let mut open = ui
                                .ctx()
                                .data(|d| d.get_temp::<bool>(open_key))
                                .unwrap_or(false);
                            let exp = widgets::expander(ui, i18n.get(Key::GUI_SRC_DETAILS_EXP), open);
                            help_card::attach(
                                &exp,
                                &HelpCardSpec {
                                    title: display_name.clone(),
                                    plain_summary: format!(
                                        "Configured APT software source ({fmt_label})."
                                    ),
                                    badges: vec![if entry.enabled {
                                        "Enabled".to_owned()
                                    } else {
                                        "Disabled".to_owned()
                                    }],
                                    tech_detail: Some(format!(
                                        "Path: {}\nURIs: {uris_str}\nComponents: {comps_str}\n{signed_by_str}",
                                        entry.path.display()
                                    )),
                                    related_command: None,
                                },
                            );
                            if exp.clicked() {
                                open = !open;
                                ui.ctx().data_mut(|d| d.insert_temp(open_key, open));
                            }
                            if open {
                                Frame::new()
                                    .fill(t.well)
                                    .stroke(Stroke::new(t.line, t.border))
                                    .corner_radius(corner(t.r(radius::MD)))
                                    .inner_margin(Margin::symmetric(12, 8))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.spacing_mut().item_spacing.y = space::XS;
                                        widgets::label(
                                            ui,
                                            format!("Path: {}", entry.path.display()),
                                            Txt::Mono,
                                            t.text_muted,
                                        );
                                        widgets::label(
                                            ui,
                                            format!("URIs: {uris_str}"),
                                            Txt::Mono,
                                            t.text_muted,
                                        );
                                        widgets::label(
                                            ui,
                                            format!("Components: {comps_str}"),
                                            Txt::Small,
                                            t.text_muted,
                                        );
                                        widgets::label(
                                            ui,
                                            &signed_by_str,
                                            Txt::Mono,
                                            t.text_muted,
                                        );
                                    });
                            }
                        });
                    },
                    |_ui| {},
                );
            });
        }
    });
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::sources::analyze;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};
    use std::path::PathBuf;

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
    fn sources_page_renders_frankendebian_missing_firmware_and_legacy_list() {
        let entries = vec![
            SourceEntry {
                path: PathBuf::from("/etc/apt/sources.list"),
                format: SourceFormat::OneLine,
                enabled: true,
                types: vec![RepoType::Deb],
                uris: vec!["https://deb.debian.org/debian".to_owned()],
                suites: vec!["bookworm".to_owned()],
                components: vec!["main".to_owned()],
                signed_by: None,
                trusted: false,
                allow_insecure: false,
                check_valid_until_disabled: false,
            },
            SourceEntry {
                path: PathBuf::from("/etc/apt/sources.list.d/debian.sources"),
                format: SourceFormat::Deb822,
                enabled: true,
                types: vec![RepoType::Deb],
                uris: vec!["https://deb.debian.org/debian".to_owned()],
                suites: vec!["sid".to_owned()],
                components: vec!["main".to_owned()],
                signed_by: Some("/usr/share/keyrings/debian-archive-keyring.gpg".to_owned()),
                trusted: false,
                allow_insecure: false,
                check_valid_until_disabled: false,
            },
        ];
        let report = analyze(&entries, Vec::new());

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_sources_page(ui, &report);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Modernize legacy sources")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Mixed releases")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Missing firmware")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Legacy format")
                .is_some()
        );
    }

    #[test]
    fn sources_page_renders_clean_report_without_modernize_button() {
        let entries = vec![SourceEntry {
            path: PathBuf::from("/etc/apt/sources.list.d/debian.sources"),
            format: SourceFormat::Deb822,
            enabled: true,
            types: vec![RepoType::Deb],
            uris: vec!["https://deb.debian.org/debian".to_owned()],
            suites: vec!["sid".to_owned()],
            components: vec!["main".to_owned(), "non-free-firmware".to_owned()],
            signed_by: Some("/usr/share/keyrings/debian-archive-keyring.gpg".to_owned()),
            trusted: false,
            allow_insecure: false,
            check_valid_until_disabled: false,
        }];
        let report = analyze(&entries, Vec::new());

        let mut h = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_sources_page(ui, &report);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Modernize legacy sources")
                .is_none()
        );

        h.get_by_role_and_label(Role::Button, "Source details")
            .click();
        h.run();
        assert!(
            h.query_by_label("Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg")
                .is_some()
        );
    }

    #[test]
    fn sources_page_hides_modernize_and_uses_ubuntu_copy_on_ubuntu_legacy() {
        use debian_update_core::sysroot::SysRoot;
        use debian_update_core::testkit::TempDir;

        let tmp = TempDir::new("sources-ubuntu-legacy").expect("tmp");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/etc")).expect("mkdir");
        std::fs::write(
            root.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        )
        .expect("os-release");
        let profile = DistroProfile::detect(&root);

        let entries = vec![SourceEntry {
            path: PathBuf::from("/etc/apt/sources.list.d/extra.list"),
            format: SourceFormat::OneLine,
            enabled: true,
            types: vec![RepoType::Deb],
            uris: vec!["https://archive.ubuntu.com/ubuntu".to_owned()],
            suites: vec!["noble".to_owned()],
            components: vec!["main".to_owned()],
            signed_by: None,
            trusted: false,
            allow_insecure: false,
            check_valid_until_disabled: false,
        }];
        let report = analyze(&entries, Vec::new());

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_sources_page_with_profile(ui, &report, Some(&profile));
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Button, "Modernize legacy sources")
                .is_none(),
            "Ubuntu-family must hide Debian apt modernize-sources button"
        );
        assert!(
            h.query_by_label("DETECTED UBUNTU / DERIVATIVE RELEASES")
                .is_some()
        );
        assert!(
            h.query_by_label("Active Ubuntu / derivative suites")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "software-properties-gtk")
                .is_some()
        );
    }
}
