//! Read-only Software Sources page (System: software sources).
//!
//! Displays detected Debian suites, diagnostic findings from
//! [`debian_update_core::sources::SourcesReport`], and configured APT source entries.
//! Strictly read-only: interactive controls only return [`SourcesPageAction`] intent values
//! and never execute commands or modify files. Every colour comes from [`theme::Tokens`].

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
    let t = theme::tokens_of(ui);
    let mut action = SourcesPageAction::None;

    head(
        ui,
        "Software sources",
        Some(
            "Where your computer downloads Debian updates and applications. Nothing is changed by looking.",
        ),
        |ui| {
            let refresh =
                widgets::button(ui, "Refresh", Some(Icon::Restart), Kind::Ghost, Size::Small);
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
        show_detected_suites(ui, report, &t);

        if has_legacy_sources(report) && show_modernize_notice(ui, &t) {
            action = SourcesPageAction::ModernizeSourcesRequested;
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

fn show_detected_suites(ui: &mut Ui, report: &SourcesReport, t: &Tokens) {
    widgets::section_cap(ui, "Detected Debian releases", true);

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
                widgets::label(ui, "Active Debian suites", Txt::Title, t.text);
                if report.detected_debian_suites.is_empty() {
                    widgets::label(
                        ui,
                        "No standard Debian suites were detected in enabled software sources.",
                        Txt::Body,
                        t.text_muted,
                    );
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        for suite in &report.detected_debian_suites {
                            widgets::badge(ui, suite, Tone::Neutral, None);
                        }
                    });
                }
            });
        });
    });
}

fn show_modernize_notice(ui: &mut Ui, t: &Tokens) -> bool {
    let mut requested = false;
    widgets::notice(ui, Tone::Info, Icon::Info, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        widgets::label(
            ui,
            "Older software source files can be updated to the modern format.",
            Txt::Label,
            t.text,
        );
        widgets::label(
            ui,
            "This converts legacy repository lists to Debian's newer format while keeping the same mirrors.",
            Txt::Small,
            t.text_muted,
        );
        let resp = widgets::button(
            ui,
            "Modernize legacy sources",
            Some(Icon::Lock),
            Kind::Normal,
            Size::Small,
        );
        help_card::attach(
            &resp,
            &HelpCardSpec {
                title: "Modernize legacy sources".to_owned(),
                plain_summary: "Converts older .list repository files into Debian's deb822 .sources format with administrator approval.".to_owned(),
                badges: vec!["Administrator required".to_owned()],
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

fn severity_badge(sev: FindingSeverity) -> (&'static str, Tone, Option<Icon>) {
    match sev {
        FindingSeverity::Error => ("Error", Tone::Bad, Some(Icon::Bug)),
        FindingSeverity::Warning => ("Warning", Tone::Warn, None),
        FindingSeverity::Info => ("Info", Tone::Info, Some(Icon::Info)),
    }
}

fn kind_label(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::MixedSuites => "Mixed releases",
        FindingKind::UbuntuReleaseOnDebian => "Ubuntu repository",
        FindingKind::UbuntuPpa => "Ubuntu PPA",
        FindingKind::BackportsOnTestingOrSid => "Backports conflict",
        FindingKind::MissingNonFreeFirmware => "Missing firmware",
        FindingKind::InsecureRepo => "Security weakened",
        FindingKind::LegacyFormat => "Legacy format",
        FindingKind::UnreadableOrMalformed => "Unreadable file",
    }
}

fn show_findings(ui: &mut Ui, findings: &[SourceFinding], t: &Tokens) {
    widgets::section_cap(ui, "Diagnostics", false);

    if findings.is_empty() {
        widgets::notice(ui, Tone::Ok, Icon::Ok, |ui| {
            widgets::label(
                ui,
                "No software source problems were found.",
                Txt::Body,
                t.text,
            );
        });
        return;
    }

    for (idx, finding) in findings.iter().enumerate() {
        ui.push_id(("source-finding", idx), |ui| {
            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::SM;
                let (sev_text, sev_tone, sev_icon) = severity_badge(finding.severity);
                let kind_text = kind_label(finding.kind);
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
                    let exp = widgets::expander(ui, "Technical details", open);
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
    widgets::section_cap(ui, "Configured sources", false);

    if entries.is_empty() {
        widgets::notice(ui, Tone::Info, Icon::File, |ui| {
            widgets::label(
                ui,
                "No APT software source entries were found.",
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
                    "Flat repository".to_owned()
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
                                    widgets::badge(ui, "Enabled", Tone::Ok, None);
                                } else {
                                    widgets::badge(ui, "Disabled", Tone::Neutral, None);
                                }
                                widgets::badge(ui, fmt_label, fmt_tone, None);
                                if !types_str.is_empty() {
                                    widgets::badge(ui, &types_str, Tone::Neutral, None);
                                }
                                if entry.has_explicit_insecure_option() {
                                    widgets::badge(ui, "Security weakened", Tone::Warn, None);
                                }
                            });
                            if !suites_str.is_empty() {
                                widgets::label(
                                    ui,
                                    format!("Suites: {suites_str}"),
                                    Txt::Small,
                                    t.text_muted,
                                );
                            }
                            let open_key = Id::unique(("source-entry-details", idx, &entry.path));
                            let mut open = ui
                                .ctx()
                                .data(|d| d.get_temp::<bool>(open_key))
                                .unwrap_or(false);
                            let exp = widgets::expander(ui, "Source details", open);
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
}
