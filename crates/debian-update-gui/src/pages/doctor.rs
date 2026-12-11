//! Read-only System & Desktop Doctor page (D28: System & desktop health).
//!
//! Renders a [`debian_update_core::doctor::DoctorReport`] with an overall health summary,
//! findings grouped by [`DoctorCategory`], compact single-line rows for healthy/informational
//! checks, and prominent detail cards with explicit read-only repair intent buttons for warnings
//! and problems. Every colour comes from [`theme::Tokens`].

use debian_update_core::doctor::{CheckStatus, DoctorCategory, DoctorFinding, DoctorReport};
use eframe::egui::{Frame, Id, Margin, Stroke, Ui};

use super::{body, head};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::{self, Icon};
use crate::theme::paint::corner;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Intent returned by [`show_doctor_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DoctorPageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only diagnostic run.
    Refresh,
    /// User clicked the suggested repair action for a finding.
    RunSuggestion {
        /// Stable finding identifier (e.g. `desktop.sound`, `privileges.sudo_group`).
        id: String,
        /// Whether acting on the suggestion requires administrator privileges.
        needs_root: bool,
    },
    /// User requested read-only diagnostic help from the assistant (MCP).
    AskAgent,
    /// User requested copying the redacted plain-text report.
    CopyReport,
}

const CATEGORY_ORDER: [DoctorCategory; 6] = [
    DoctorCategory::Packages,
    DoctorCategory::Desktop,
    DoctorCategory::Hardware,
    DoctorCategory::Privileges,
    DoctorCategory::Boot,
    DoctorCategory::Services,
];

/// Renders the read-only Doctor health check page.
pub fn show_doctor_page(ui: &mut Ui, report: &DoctorReport) -> DoctorPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = DoctorPageAction::None;

    head(
        ui,
        i18n.get(Key::GUI_DOCTOR_TITLE),
        Some(i18n.get(Key::GUI_DOCTOR_SUB)),
        |ui| {
            // Right-to-left layout: first button added appears rightmost.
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
                    title: "Refresh health checks".to_owned(),
                    plain_summary:
                        "Runs all read-only system and desktop checks again without making changes."
                            .to_owned(),
                    badges: vec![i18n.get(Key::GUI_COMMON_READ_ONLY).to_owned()],
                    tech_detail: None,
                    related_command: None,
                },
            );
            if refresh.clicked() {
                action = DoctorPageAction::Refresh;
            }
            let copy = widgets::button(
                ui,
                i18n.get(Key::GUI_FAILED_COPY_REPORT),
                Some(Icon::File),
                Kind::Normal,
                Size::Small,
            );
            help_card::attach(
                &copy,
                &HelpCardSpec {
                    title: "Copy diagnostic report".to_owned(),
                    plain_summary: "Copies a plain-text summary of the current findings to the clipboard for troubleshooting.".to_owned(),
                    badges: vec!["Redacted".to_owned()],
                    tech_detail: Some(
                        "Sensitive fields are redacted before copying so you can share the summary safely.".to_owned(),
                    ),
                    related_command: None,
                },
            );
            if copy.clicked() {
                action = DoctorPageAction::CopyReport;
            }
            let ask = widgets::button(
                ui,
                i18n.get(Key::GUI_FAILURE_ASK_AGENT),
                Some(Icon::Doctor),
                Kind::Normal,
                Size::Small,
            );
            help_card::attach(
                &ask,
                &HelpCardSpec {
                    title: "Ask diagnostic assistant".to_owned(),
                    plain_summary: "Opens read-only diagnostic guidance. Nothing on your computer is changed without your approval.".to_owned(),
                    badges: vec![i18n.get(Key::GUI_COMMON_READ_ONLY).to_owned()],
                    tech_detail: Some(
                        "Shares the structured Doctor findings with the read-only assistant.".to_owned(),
                    ),
                    related_command: None,
                },
            );
            if ask.clicked() {
                action = DoctorPageAction::AskAgent;
            }
        },
    );

    body(ui, "doctor-page", |ui| {
        show_overall_summary(ui, report, &t);

        if report.findings.is_empty() {
            widgets::notice(ui, Tone::Ok, Icon::Ok, |ui| {
                widgets::label(
                    ui,
                    i18n.get(Key::GUI_DOCTOR_NO_ISSUES),
                    Txt::Body,
                    t.text,
                );
            });
            return;
        }

        let mut first_section = true;
        for category in CATEGORY_ORDER {
            let items: Vec<&DoctorFinding> = report
                .findings
                .iter()
                .filter(|f| f.category == category)
                .collect();
            if items.is_empty() {
                continue;
            }
            widgets::section_cap(ui, category_title_i18n(ui, category), first_section);
            first_section = false;

            let mut issues = Vec::new();
            let mut quiet = Vec::new();
            for finding in items {
                match finding.status {
                    CheckStatus::Ok | CheckStatus::Info => quiet.push(finding),
                    CheckStatus::Warn | CheckStatus::Problem | CheckStatus::Unknown => {
                        issues.push(finding);
                    }
                }
            }

            for finding in issues {
                if let Some(act) = show_finding_card(ui, finding, &t) {
                    action = act;
                }
            }

            if !quiet.is_empty() {
                show_compact_findings(ui, &quiet, &t);
            }
        }
    });

    action
}

fn category_title_i18n(ui: &Ui, category: DoctorCategory) -> &'static str {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match category {
        DoctorCategory::Packages => i18n.get(Key::GUI_DOCTOR_CAT_PACKAGES),
        DoctorCategory::Desktop => i18n.get(Key::GUI_DOCTOR_CAT_DESKTOP),
        DoctorCategory::Hardware => i18n.get(Key::GUI_DOCTOR_CAT_HARDWARE),
        DoctorCategory::Privileges => i18n.get(Key::GUI_DOCTOR_CAT_PRIVILEGES),
        DoctorCategory::Boot => i18n.get(Key::GUI_DOCTOR_CAT_BOOT),
        DoctorCategory::Services => i18n.get(Key::GUI_DOCTOR_CAT_SERVICES),
    }
}

fn category_title(category: DoctorCategory) -> &'static str {
    match category {
        DoctorCategory::Packages => "Packages",
        DoctorCategory::Desktop => "Desktop",
        DoctorCategory::Hardware => "Hardware",
        DoctorCategory::Privileges => "Privileges",
        DoctorCategory::Boot => "Boot and startup",
        DoctorCategory::Services => "Services",
    }
}

fn status_badge(ui: &Ui, status: CheckStatus) -> (&'static str, Tone, Option<Icon>) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    match status {
        CheckStatus::Ok => (i18n.get(Key::GUI_DOCTOR_BADGE_OK), Tone::Ok, Some(Icon::Check)),
        CheckStatus::Info => (i18n.get(Key::GUI_DOCTOR_BADGE_INFO), Tone::Info, Some(Icon::Info)),
        CheckStatus::Unknown => (i18n.get(Key::GUI_DOCTOR_BADGE_UNKNOWN), Tone::Neutral, None),
        CheckStatus::Warn => (i18n.get(Key::GUI_DOCTOR_BADGE_WARN), Tone::Warn, None),
        CheckStatus::Problem => (i18n.get(Key::GUI_DOCTOR_BADGE_PROBLEM), Tone::Bad, Some(Icon::Bug)),
    }
}

fn show_overall_summary(ui: &mut Ui, report: &DoctorReport, t: &Tokens) {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let (tone, icon, headline) = match report.overall {
        CheckStatus::Ok => (Tone::Ok, Icon::Ok, i18n.get(Key::GUI_DOCTOR_OVERALL_OK)),
        CheckStatus::Info => (Tone::Info, Icon::Info, i18n.get(Key::GUI_DOCTOR_OVERALL_INFO)),
        CheckStatus::Unknown => (
            Tone::Neutral,
            Icon::Info,
            i18n.get(Key::GUI_DOCTOR_OVERALL_UNKNOWN),
        ),
        CheckStatus::Warn => (
            Tone::Warn,
            Icon::Doctor,
            i18n.get(Key::GUI_DOCTOR_OVERALL_WARN),
        ),
        CheckStatus::Problem => (
            Tone::Bad,
            Icon::Bug,
            i18n.get(Key::GUI_DOCTOR_OVERALL_PROBLEM),
        ),
    };

    let total = report.findings.len();
    let problems = report
        .findings
        .iter()
        .filter(|f| f.status == CheckStatus::Problem)
        .count();
    let warnings = report
        .findings
        .iter()
        .filter(|f| f.status == CheckStatus::Warn)
        .count();

    let count_line = i18n.fmt(
        Key::GUI_DOCTOR_COUNT_LINE,
        &[
            ("total", &total),
            ("problems", &problems),
            ("warnings", &warnings),
        ],
    );

    widgets::notice(ui, tone, icon, |ui| {
        ui.spacing_mut().item_spacing.y = space::XS;
        widgets::label(ui, headline, Txt::Title, t.text);
        widgets::label(ui, count_line, Txt::Small, t.text_muted);
    });
}

fn show_compact_findings(ui: &mut Ui, findings: &[&DoctorFinding], t: &Tokens) {
    widgets::list(ui, false, |ui| {
        for (idx, finding) in findings.iter().enumerate() {
            ui.push_id(("doctor-compact", idx, &finding.id), |ui| {
                let (badge_text, badge_tone, badge_icon) = status_badge(ui, finding.status);
                let lead_icon = match finding.status {
                    CheckStatus::Ok => Icon::Ok,
                    _ => Icon::Info,
                };
                let lead_ink = match finding.status {
                    CheckStatus::Ok => t.text_muted,
                    _ => badge_tone.ink(t),
                };
                widgets::row(
                    ui,
                    idx == 0,
                    true,
                    |ui| {
                        icons::show(ui, lead_icon, size::ICON_MD, lead_ink);
                    },
                    |ui| {
                        widgets::label(ui, &finding.summary, Txt::Body, t.text);
                    },
                    |ui| {
                        widgets::badge(ui, badge_text, badge_tone, badge_icon);
                    },
                );
            });
        }
    });
}

fn finding_title(finding: &DoctorFinding) -> String {
    match finding.id.as_str() {
        "packages.dpkg" => "Package database".to_owned(),
        "packages.apt_locks" => "Package manager lock".to_owned(),
        "franken_debian.hygiene" => "Repository and linker safety".to_owned(),
        "multilib.i386" => "32-bit (i386) package sync".to_owned(),
        "desktop.sound" => "Sound service".to_owned(),
        "desktop.pipewire" => "PipeWire audio service".to_owned(),
        "desktop.portal" => "Desktop portal service".to_owned(),
        "desktop.session" => "Desktop login sessions".to_owned(),
        "hardware.nvidia" => "NVIDIA kernel modesetting".to_owned(),
        "hardware.amd_driver" => "AMD graphics driver".to_owned(),
        "hardware.amd_dkms_conflict" => "AMD DKMS driver conflict".to_owned(),
        "packages.amd_foreign_repo" => "Foreign AMD graphics repository".to_owned(),
        "hardware.mesa_multiarch_parity" => "32-bit Mesa graphics parity".to_owned(),
        "hardware.amd_opencl_conflict" => "AMD OpenCL and ROCm paths".to_owned(),
        "hardware.amd_compute_groups" => "AMD GPU compute groups".to_owned(),
        "hardware.amd_hsa_override" => "AMD HSA architecture override".to_owned(),
        "hardware.amd_dmem_vram" => "Kernel VRAM protection (dmem)".to_owned(),
        "privileges.sudo_group" => "Administrator access".to_owned(),
        "boot.space" => "Boot partition space".to_owned(),
        "boot.reboot" => "System restart".to_owned(),
        "boot.secureboot" => "Secure Boot".to_owned(),
        "boot.eac_grub_bootnext" => "EAC GRUB BootNext".to_owned(),
        "services.failed" => "System services".to_owned(),
        "services.printing" => "Printing and network discovery".to_owned(),
        other => {
            let tail = other.rsplit('.').next().unwrap_or(other);
            let words = tail.replace(['_', '-'], " ");
            let mut chars = words.chars();
            match chars.next() {
                Some(first) => {
                    let mut out = first.to_uppercase().to_string();
                    out.push_str(chars.as_str());
                    out
                }
                None => category_title(finding.category).to_owned(),
            }
        }
    }
}

fn has_automated_fix(finding: &DoctorFinding) -> bool {
    if finding.needs_root {
        matches!(
            finding.id.as_str(),
            "packages.dpkg" | "privileges.sudo_group"
        )
    } else {
        matches!(
            finding.id.as_str(),
            "desktop.sound" | "desktop.pipewire" | "desktop.portal"
        )
    }
}

fn finding_help_spec(finding: &DoctorFinding, title: &str) -> HelpCardSpec {
    let mut badges = vec![category_title(finding.category).to_owned()];
    if finding.suggestion.is_some() {
        badges.push(if finding.needs_root {
            "Administrator required".to_owned()
        } else {
            "No administrator needed".to_owned()
        });
    }
    let tech_detail = if finding.detail.is_empty() {
        Some(format!("Check ID: {}", finding.id))
    } else {
        Some(format!("Check ID: {}\n{}", finding.id, finding.detail))
    };
    HelpCardSpec {
        title: title.to_owned(),
        plain_summary: finding.summary.clone(),
        badges,
        tech_detail,
        related_command: finding.suggestion.clone(),
    }
}

fn show_finding_card(ui: &mut Ui, finding: &DoctorFinding, t: &Tokens) -> Option<DoctorPageAction> {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let mut triggered = None;
    let title = finding_title(finding);
    let help = finding_help_spec(finding, &title);

    ui.push_id(&finding.id, |ui| {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.spacing_mut().item_spacing.y = space::SM;

            let (badge_text, badge_tone, badge_icon) = status_badge(ui, finding.status);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label_line(ui, &title, Txt::Title, t.text);
                widgets::badge(ui, badge_text, badge_tone, badge_icon);
            });

            widgets::label(ui, &finding.summary, Txt::Body, t.text);

            let has_tech = !finding.id.is_empty()
                || !finding.detail.is_empty()
                || finding.suggestion.is_some();
            if has_tech {
                let open_key = Id::unique(("doctor-finding-details", &finding.id));
                let mut open = ui
                    .ctx()
                    .data(|d| d.get_temp::<bool>(open_key))
                    .unwrap_or(false);
                let exp = widgets::expander(ui, i18n.get(Key::GUI_HELP_CARD_TECH_DETAILS), open);
                help_card::attach(&exp, &help);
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
                                i18n.fmt(Key::GUI_DOCTOR_CHECK_ID, &[("id", &finding.id)]),
                                Txt::Mono,
                                t.text_muted,
                            );
                            if !finding.detail.is_empty() {
                                widgets::label(ui, &finding.detail, Txt::Mono, t.text_muted);
                            }
                            if let Some(suggestion) = &finding.suggestion {
                                widgets::label(
                                    ui,
                                    i18n.fmt(
                                        Key::GUI_DOCTOR_SUGGESTED_ACTION,
                                        &[("action", suggestion)],
                                    ),
                                    Txt::Mono,
                                    t.text_muted,
                                );
                            }
                        });
                }
            }

            if let Some(suggestion) = &finding.suggestion {
                ui.add_space(space::XS);
                if has_automated_fix(finding) {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        if finding.needs_root {
                            widgets::badge(
                                ui,
                                i18n.get(Key::GUI_DOCTOR_ADMIN_REQUIRED),
                                Tone::Warn,
                                Some(Icon::Lock),
                            );
                            let btn = widgets::button(
                                ui,
                                i18n.get(Key::GUI_DOCTOR_RUN_FIX_ADMIN),
                                Some(Icon::Lock),
                                Kind::Normal,
                                Size::Small,
                            );
                            help_card::attach(&btn, &help);
                            if btn.clicked() {
                                triggered = Some(DoctorPageAction::RunSuggestion {
                                    id: finding.id.clone(),
                                    needs_root: true,
                                });
                            }
                        } else {
                            widgets::badge(
                                ui,
                                i18n.get(Key::GUI_DOCTOR_NO_ADMIN_NEEDED),
                                Tone::Ok,
                                Some(Icon::Check),
                            );
                            let btn = widgets::button(
                                ui,
                                i18n.get(Key::GUI_DOCTOR_RUN_FIX_USER),
                                Some(Icon::Restart),
                                Kind::Normal,
                                Size::Small,
                            );
                            help_card::attach(&btn, &help);
                            if btn.clicked() {
                                triggered = Some(DoctorPageAction::RunSuggestion {
                                    id: finding.id.clone(),
                                    needs_root: false,
                                });
                            }
                        }
                    });
                } else {
                    if finding.needs_root {
                        widgets::badge(
                            ui,
                            i18n.get(Key::GUI_DOCTOR_ADMIN_REQUIRED),
                            Tone::Warn,
                            Some(Icon::Lock),
                        );
                    }
                    widgets::label(ui, suggestion, Txt::Small, t.text_muted);
                }
            }
        });
    });

    triggered
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT as _, Queryable as _};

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
    fn doctor_page_renders_pipewire_user_fix_sudo_warning_and_ask_agent() {
        let report = DoctorReport {
            overall: CheckStatus::Warn,
            findings: vec![
                DoctorFinding {
                    id: "desktop.sound".to_owned(),
                    category: DoctorCategory::Desktop,
                    status: CheckStatus::Warn,
                    summary: "Sound is not running.".to_owned(),
                    detail: "pipewire.service: inactive, wireplumber.service: active.".to_owned(),
                    suggestion: Some(
                        "Restart sound services (systemctl --user restart pipewire wireplumber)"
                            .to_owned(),
                    ),
                    needs_root: false,
                },
                DoctorFinding {
                    id: "privileges.sudo_group".to_owned(),
                    category: DoctorCategory::Privileges,
                    status: CheckStatus::Warn,
                    summary: "Your account cannot install updates. Ask the person who knows the root password to add you to the sudo group once.".to_owned(),
                    detail: "Account is not listed in the sudo group (checked via id -Gn)."
                        .to_owned(),
                    suggestion: Some("Ask an administrator to run: adduser alice sudo".to_owned()),
                    needs_root: true,
                },
            ],
        };

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_doctor_page(ui, &report);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Ask agent")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Copy report")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Run fix (no administrator needed)")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Run fix (needs administrator)")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("pipewire.service: inactive")
                .is_none(),
            "technical details should be collapsed by default"
        );
        // Expanding the first "Technical details" expander reveals the unit status.
        {
            let mut expanders = h.query_all_by_role_and_label(Role::Button, "Technical details");
            let first = expanders
                .next()
                .expect("expected Technical details expander");
            first.click();
        }
        h.run();
        assert!(
            h.query_by_label_contains("pipewire.service: inactive")
                .is_some()
        );
    }

    #[test]
    fn doctor_page_renders_healthy_report_cleanly() {
        let report = DoctorReport {
            overall: CheckStatus::Ok,
            findings: vec![DoctorFinding {
                id: "packages.dpkg".to_owned(),
                category: DoctorCategory::Packages,
                status: CheckStatus::Ok,
                summary: "The package database is healthy.".to_owned(),
                detail: "No interrupted installations, broken packages, or active package locks were found.".to_owned(),
                suggestion: None,
                needs_root: false,
            }],
        };

        let mut h = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_doctor_page(ui, &report);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Ask agent")
                .is_some()
        );
        assert!(
            h.query_by_label("The package database is healthy.")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("No interrupted installations")
                .is_none(),
            "healthy findings should hide technical detail prose"
        );
    }

    #[test]
    fn doctor_advisory_findings_show_clean_titles_and_guidance_without_broken_run_fix_button() {
        let report = DoctorReport {
            overall: CheckStatus::Problem,
            findings: vec![
                DoctorFinding {
                    id: "franken_debian.hygiene".to_owned(),
                    category: DoctorCategory::Packages,
                    status: CheckStatus::Problem,
                    summary: "Foreign repository detected.".to_owned(),
                    detail: "Ubuntu PPA present.".to_owned(),
                    suggestion: Some(
                        "Remove non-Debian repositories from /etc/apt/sources.list.d.".to_owned(),
                    ),
                    needs_root: true,
                },
                DoctorFinding {
                    id: "hardware.amd_hsa_override".to_owned(),
                    category: DoctorCategory::Hardware,
                    status: CheckStatus::Warn,
                    summary: "HSA_OVERRIDE_GFX_VERSION is active.".to_owned(),
                    detail: "HSA_OVERRIDE_GFX_VERSION=10.3.0".to_owned(),
                    suggestion: Some(
                        "Unset HSA_OVERRIDE_GFX_VERSION in your environment.".to_owned(),
                    ),
                    needs_root: false,
                },
            ],
        };

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_doctor_page(ui, &report);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_label("Repository and linker safety").is_some());
        assert!(
            h.query_by_label("AMD HSA architecture override").is_some()
        );
        assert!(
            h.query_by_label("Remove non-Debian repositories from /etc/apt/sources.list.d.")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Run fix (needs administrator)")
                .is_none(),
            "manual advisory root findings must not show broken Run fix buttons"
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Run fix (no administrator needed)")
                .is_none(),
            "manual advisory user findings must not show broken Run fix buttons"
        );
    }
}
