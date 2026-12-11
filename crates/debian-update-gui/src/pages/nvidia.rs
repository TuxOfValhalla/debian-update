//! Read-only NVIDIA Driver page (D30, D34).
//!
//! Displays passively probed NVIDIA PCI hardware and kernel module state,
//! 32-bit (`i386`) multiarch and Steam runtime readiness, and the Holy Trinity
//! coherence verdict across userspace and every installed kernel. Strictly
//! read-only: interactive controls return [`NvidiaPageAction`] intent values
//! and never execute shell commands. Every colour comes from [`theme::Tokens`].

use debian_update_core::distro::DistroProfile;
use debian_update_core::nvidia::{
    DkmsKernelAction, DkmsKernelMatrix, DkmsMatrixEntry, KernelModulePlan, KernelTopology,
    ModuleSource, MultiarchStatus, NVIDIA_INSTALL_OPEN, NvidiaDriverOffer, NvidiaHardware,
    NvidiaOneClickPlan, NvidiaOneClickStage, RustGuardDriverAdvice, TrinityReport, TrinityVerdict,
};
use debian_update_core::secureboot::{MokState, SecureBoot};
use debian_update_core::shield::{
    self, CachyosNvidiaMasterApply, DebianNvidiaApply, ShieldVerdict,
};
use eframe::egui::Ui;

use super::{body, head};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Intent returned by [`show_nvidia_page`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvidiaPageAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only probe of NVIDIA hardware and kernel modules.
    Refresh,
    /// User requested planning a driver repair or synchronization action.
    PlanFix,
}

/// Read-only model rendered by [`show_nvidia_page`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaPageModel {
    /// Passively probed NVIDIA PCI hardware, loaded module, and `.run` conflict state.
    pub hardware: NvidiaHardware,
    /// 32-bit (`i386`) multiarch and Steam runtime readiness, when checked.
    pub multiarch: Option<MultiarchStatus>,
    /// Overall Holy Trinity coherence report across userspace and installed kernels.
    pub trinity: TrinityReport,
}

/// Renders the read-only NVIDIA Driver page.
pub fn show_nvidia_page(ui: &mut Ui, model: &NvidiaPageModel) -> NvidiaPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = NvidiaPageAction::None;

    head(
        ui,
        i18n.get(Key::GUI_NV_TITLE),
        Some(i18n.get(Key::GUI_NV_SUB_BASE)),
        |ui| {
            if widgets::button(
                ui,
                i18n.get(Key::GUI_COMMON_REFRESH),
                Some(Icon::Restart),
                Kind::Ghost,
                Size::Small,
            )
            .clicked()
            {
                action = NvidiaPageAction::Refresh;
            }
        },
    );

    body(ui, "nvidia-page", |ui| {
        if model.hardware.run_installer_detected {
            widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(
                    ui,
                    i18n.get(Key::GUI_NV_RUN_DETECTED_TITLE),
                    Txt::Title,
                    t.text,
                );
                widgets::label(
                    ui,
                    i18n.get(Key::GUI_NV_RUN_DETECTED_BODY),
                    Txt::Body,
                    t.text,
                );
            });
        }

        show_hardware_summary(ui, &model.hardware, &t);
        show_multiarch_section(ui, &model.hardware, model.multiarch.as_ref(), &t);

        if show_trinity_section(ui, &model.trinity, &t) == NvidiaPageAction::PlanFix {
            action = NvidiaPageAction::PlanFix;
        }
    });

    action
}

fn show_hardware_summary(ui: &mut Ui, hardware: &NvidiaHardware, t: &Tokens) {
    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_NV_HW_CAP),
        true,
    );

    let tile_tone = if hardware.run_installer_detected {
        Tone::Bad
    } else if hardware.pci_gpu_present {
        Tone::Ok
    } else {
        Tone::Neutral
    };
    let loaded_line = match hardware.loaded_version.as_deref() {
        Some(ver) => format!("Loaded module {ver}"),
        None => "Kernel module not loaded".to_owned(),
    };

    widgets::list(ui, false, |ui| {
        widgets::row(
            ui,
            true,
            false,
            |ui| {
                widgets::tile(ui, Icon::Gpu, tile_tone, true, size::TILE);
            },
            |ui| {
                widgets::title_sub(ui, "Graphics hardware", Some(&loaded_line), t);
            },
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    if hardware.run_installer_detected {
                        widgets::badge(ui, ".run conflict", Tone::Bad, Some(Icon::Bug));
                    }
                    if let Some(false) = hardware.modeset_enabled {
                        widgets::badge(ui, "modeset disabled", Tone::Warn, None);
                    } else if let Some(true) = hardware.modeset_enabled {
                        widgets::badge(ui, "modeset on", Tone::Ok, None);
                    }
                    if hardware.pci_gpu_present {
                        widgets::badge(ui, "PCI GPU detected", Tone::Ok, Some(Icon::Check));
                    } else {
                        widgets::badge(ui, "No NVIDIA PCI GPU", Tone::Neutral, None);
                    }
                });
            },
        );
    });
}

fn show_multiarch_section(
    ui: &mut Ui,
    hardware: &NvidiaHardware,
    multiarch: Option<&MultiarchStatus>,
    t: &Tokens,
) {
    let Some(ma) = multiarch else {
        if !hardware.pci_gpu_present {
            return;
        }
        widgets::section_cap(ui, "32-bit multiarch and Steam readiness", false);
        widgets::list(ui, false, |ui| {
            widgets::row(
                ui,
                true,
                true,
                |ui| {
                    widgets::tile(ui, Icon::Layers, Tone::Neutral, true, size::TILE);
                },
                |ui| {
                    widgets::label(ui, "32-bit (i386) runtime libraries", Txt::Label, t.text);
                },
                |ui| {
                    widgets::badge(ui, "Not checked", Tone::Neutral, None);
                },
            );
        });
        return;
    };

    widgets::section_cap(ui, "32-bit multiarch and Steam readiness", false);

    if ma.i386_enabled && ma.nvidia_i386_libs_installed {
        widgets::list(ui, false, |ui| {
            widgets::row(
                ui,
                true,
                true,
                |ui| {
                    widgets::tile(ui, Icon::Layers, Tone::Ok, true, size::TILE);
                },
                |ui| {
                    widgets::label(ui, "32-bit (i386) runtime libraries", Txt::Label, t.text);
                },
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        widgets::badge(
                            ui,
                            "32-bit NVIDIA libs installed",
                            Tone::Ok,
                            Some(Icon::Check),
                        );
                        widgets::badge(ui, "i386 enabled", Tone::Ok, Some(Icon::Check));
                    });
                },
            );
        });
    } else {
        widgets::notice(ui, Tone::Warn, Icon::Layers, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label_line(ui, "32-bit (i386) runtime libraries", Txt::Title, t.text);
                if ma.i386_enabled {
                    widgets::badge(ui, "i386 enabled", Tone::Ok, Some(Icon::Check));
                } else {
                    widgets::badge(ui, "i386 not enabled", Tone::Warn, None);
                }
                if !ma.nvidia_i386_libs_installed {
                    widgets::badge(ui, "32-bit NVIDIA libs missing", Tone::Warn, None);
                }
            });

            widgets::label(ui, &ma.steam_ready_note, Txt::Body, t.text);

            if !ma.missing_i386_libs.is_empty() {
                widgets::label(
                    ui,
                    format!("Missing i386 packages: {}", ma.missing_i386_libs.join(", ")),
                    Txt::Mono,
                    t.text_muted,
                );
            }
        });
    }
}

fn verdict_meta(verdict: &TrinityVerdict) -> (Tone, Icon, &'static str, &'static str) {
    match verdict {
        TrinityVerdict::Coherent => (Tone::Ok, Icon::Ok, "Driver coherent", "Coherent"),
        TrinityVerdict::NoNvidiaHardware => (
            Tone::Neutral,
            Icon::Gpu,
            "No NVIDIA hardware detected",
            "Not present",
        ),
        TrinityVerdict::WaitForModules { .. } => (
            Tone::Warn,
            Icon::Hourglass,
            "Waiting for kernel modules",
            "Waiting for modules",
        ),
        TrinityVerdict::VersionMismatch { .. } => (
            Tone::Bad,
            Icon::Bug,
            "Driver version mismatch",
            "Version mismatch",
        ),
        TrinityVerdict::MissingUserspace => (
            Tone::Warn,
            Icon::Info,
            "Userspace driver missing",
            "Missing userspace",
        ),
        TrinityVerdict::RunInstallerConflict => (
            Tone::Bad,
            Icon::Bug,
            "Standalone .run installer conflict",
            "Conflict",
        ),
    }
}

fn source_badge(source: ModuleSource) -> (&'static str, Tone) {
    match source {
        ModuleSource::CachyOsPrebuilt => ("CachyOS prebuilt", Tone::Accent),
        ModuleSource::Dkms => ("DKMS", Tone::Neutral),
        ModuleSource::Missing => ("Missing", Tone::Bad),
    }
}

fn show_trinity_section(ui: &mut Ui, report: &TrinityReport, t: &Tokens) -> NvidiaPageAction {
    let mut action = NvidiaPageAction::None;

    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_NV_TRINITY_CAP),
        false,
    );

    let (tone, icon, title, badge_text) = verdict_meta(&report.verdict);
    let is_issue = matches!(
        report.verdict,
        TrinityVerdict::WaitForModules { .. }
            | TrinityVerdict::VersionMismatch { .. }
            | TrinityVerdict::MissingUserspace
            | TrinityVerdict::RunInstallerConflict
    );

    if !is_issue {
        let sub = report
            .userspace_version
            .as_deref()
            .map(|us| format!("Userspace driver {us}"));
        widgets::list(ui, false, |ui| {
            widgets::row(
                ui,
                true,
                true,
                |ui| {
                    widgets::tile(ui, icon, tone, true, size::TILE);
                },
                |ui| {
                    widgets::title_sub(ui, title, sub.as_deref(), t);
                },
                |ui| {
                    widgets::badge(ui, badge_text, tone, None);
                },
            );
        });
    } else {
        widgets::notice(ui, tone, icon, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label_line(ui, title, Txt::Title, t.text);
                widgets::badge(ui, badge_text, tone, None);
            });

            if let Some(us) = report.userspace_version.as_deref() {
                widgets::label(
                    ui,
                    format!("Userspace driver version: {us}"),
                    Txt::Mono,
                    t.text_muted,
                );
            }

            widgets::label(ui, &report.summary, Txt::Body, t.text);

            match &report.verdict {
                TrinityVerdict::WaitForModules { missing_kernels }
                    if !missing_kernels.is_empty() =>
                {
                    widgets::label(
                        ui,
                        format!("Missing modules for: {}", missing_kernels.join(", ")),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                TrinityVerdict::VersionMismatch {
                    userspace,
                    mismatches,
                } if !mismatches.is_empty() => {
                    let detail = mismatches
                        .iter()
                        .map(|(rel, ver)| format!("{rel} ({ver})"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    widgets::label(
                        ui,
                        format!("Userspace {userspace} conflicts with: {detail}"),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                _ => {}
            }

            let needs_fix = matches!(
                report.verdict,
                TrinityVerdict::WaitForModules { .. }
                    | TrinityVerdict::VersionMismatch { .. }
                    | TrinityVerdict::MissingUserspace
            );
            if needs_fix {
                ui.add_space(space::XS);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    let can_plan = NVIDIA_INSTALL_OPEN;
                    ui.add_enabled_ui(can_plan, |ui| {
                        let resp = widgets::button(
                            ui,
                            "Plan driver fix",
                            Some(Icon::Lock),
                            Kind::Normal,
                            Size::Small,
                        )
                        .on_disabled_hover_text(
                            "NVIDIA driver changes are currently read-only pending real-hardware verification.",
                        );
                        if resp.clicked() {
                            action = NvidiaPageAction::PlanFix;
                        }
                    });
                    if !can_plan {
                        widgets::badge(ui, "Read-only", Tone::Neutral, Some(Icon::Lock))
                            .on_hover_text(
                                "NVIDIA driver changes are currently read-only pending real-hardware verification.",
                            );
                    }
                });
            }
        });
    }

    if !report.per_kernel.is_empty() {
        widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_NV_PER_KERNEL_CAP),
        false,
    );
        show_per_kernel_list(ui, &report.per_kernel, None, t);
    }

    action
}

fn stock_distro_badge_label(profile: Option<&DistroProfile>) -> String {
    match profile {
        Some(p) => format!("Stock {}", p.kind.display_name()),
        None => "Stock Debian".to_owned(),
    }
}

fn topology_badge_label(topo: KernelTopology, profile: Option<&DistroProfile>) -> String {
    match profile {
        Some(p) => match topo {
            KernelTopology::NoKernels => "No kernels".to_owned(),
            KernelTopology::StandaloneDebian => format!("Standalone {}", p.kind.display_name()),
            KernelTopology::CachyOsOnly => "CachyOS".to_owned(),
            KernelTopology::Hybrid => format!("Hybrid {} + CachyOS", p.kind.display_name()),
        },
        None => topo.display_label().to_owned(),
    }
}

fn show_per_kernel_list(
    ui: &mut Ui,
    plans: &[KernelModulePlan],
    profile: Option<&DistroProfile>,
    t: &Tokens,
) {
    let stock_label = stock_distro_badge_label(profile);
    widgets::list(ui, false, |ui| {
        for (idx, plan) in plans.iter().enumerate() {
            widgets::row(
                ui,
                idx == 0,
                plan.ok,
                |ui| {
                    let tile_tone = if plan.ok {
                        Tone::Ok
                    } else if !plan.module_present {
                        Tone::Warn
                    } else {
                        Tone::Bad
                    };
                    widgets::tile(ui, Icon::Kernel, tile_tone, false, size::TILE);
                },
                |ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, &plan.kernel_release, Txt::Label, t.text);
                            if plan.is_cachyos {
                                widgets::badge(ui, "CachyOS", Tone::Info, None);
                            } else {
                                widgets::badge(ui, &stock_label, Tone::Neutral, None);
                            }
                            let (src_text, src_tone) = source_badge(plan.required_source);
                            widgets::badge(ui, src_text, src_tone, None);
                            if plan.ok
                                && let Some(ver) = plan.module_version.as_deref()
                            {
                                widgets::label_line(ui, ver, Txt::Mono, t.text_muted);
                            }
                        });
                        if !plan.ok {
                            let ver_line = match plan.module_version.as_deref() {
                                Some(ver) => format!("Module {ver}: {}", plan.reason),
                                None => plan.reason.clone(),
                            };
                            widgets::label(ui, ver_line, Txt::Small, t.text_muted);
                        }
                    });
                },
                |ui| {
                    if plan.ok {
                        widgets::badge(ui, "OK", Tone::Ok, Some(Icon::Check));
                    } else if !plan.module_present {
                        widgets::badge(ui, "Missing", Tone::Warn, None);
                    } else {
                        widgets::badge(ui, "Mismatch", Tone::Bad, Some(Icon::Bug));
                    }
                },
            );
        }
    });
}

// ------------------------------------------------------------------ full page (Wave 10)

/// Intent returned by [`show_nvidia_page_full`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvidiaFullAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only probe.
    Refresh,
    /// User requested planning a driver repair.
    PlanFix,
    /// User requested starting the 3-step MOK enrollment flow (`HelperRequest::MokEnroll`).
    EnrollMok,
    /// User requested the 1-click single-password NVIDIA bundle apply
    /// (`HelperRequest::ApplyCachyosBundle`).
    Apply,
}

/// Interactive view state for [`show_nvidia_page_full`], keeping technical details collapsed by
/// default in line with quiet UI principles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NvidiaFullState {
    /// Whether the expandable `Details` section is currently open (collapsed by default).
    pub details_open: bool,
}

/// Complete read-only model rendered by [`show_nvidia_page_full`], extending [`NvidiaPageModel`]
/// with RustGuard's approved driver offer, selective DKMS-vs-prebuilt kernel matrix, and 1-click
/// MOK + bundle readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaFullModel {
    /// Base hardware, 32-bit multiarch, and Holy Trinity coherence snapshot.
    pub base: NvidiaPageModel,
    /// RustGuard hardware-to-driver recommendation (exposes only the sole approved offer, or
    /// refuses Fermi/older and incompatible multi-GPU mixes).
    pub advice: RustGuardDriverAdvice,
    /// Selective DKMS vs CachyOS prebuilt kernel matrix across standalone or hybrid kernels.
    pub dkms_matrix: Option<DkmsKernelMatrix>,
    /// End-to-end MOK + 1-click orchestration plan, when evaluated.
    pub one_click: Option<NvidiaOneClickPlan>,
}

/// Renders the full NVIDIA Driver page with quiet progressive disclosure:
/// * When everything is coherent and ready, shows a calm status summary with RustGuard's approved
///   driver offer and keeps per-kernel/technical details tucked behind a collapsed `Details`
///   expander.
/// * When MOK enrollment is required (`Missing` or `Pending`), surfaces the 3-step MOK Manager
///   guide and `Enroll MOK` action.
/// * When driver installation or selective DKMS synchronization is needed and MOK is ready,
///   surfaces the single 1-click `Apply` action (gated while [`NVIDIA_INSTALL_OPEN`] is `false`).
pub fn show_nvidia_page_full(
    ui: &mut Ui,
    model: &NvidiaFullModel,
    state: &mut NvidiaFullState,
) -> NvidiaFullAction {
    show_nvidia_page_full_with_profile(ui, model, state, None)
}

/// Renders the full NVIDIA Driver page with [`DistroProfile`] RustGuard gating.
pub fn show_nvidia_page_full_with_profile(
    ui: &mut Ui,
    model: &NvidiaFullModel,
    state: &mut NvidiaFullState,
    profile: Option<&DistroProfile>,
) -> NvidiaFullAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = NvidiaFullAction::None;

    head(
        ui,
        i18n.get(Key::GUI_NV_TITLE),
        Some(i18n.get(Key::GUI_NV_SUB_FULL)),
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
                    title: "Refresh NVIDIA probe".to_owned(),
                    plain_summary: "Re-checks PCI NVIDIA GPUs, installed userspace and kernel module versions, 32-bit gaming libraries, and Secure Boot MOK state.".to_owned(),
                    badges: vec![i18n.get(Key::GUI_COMMON_READ_ONLY).to_owned()],
                    tech_detail: None,
                    related_command: Some("nvidia-smi".to_owned()),
                },
            );
            if refresh.clicked() {
                action = NvidiaFullAction::Refresh;
            }
        },
    );

    body(ui, "nvidia-full-page", |ui| {
        if model.base.hardware.run_installer_detected {
            widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(
                    ui,
                    i18n.get(Key::GUI_NV_RUN_DETECTED_TITLE),
                    Txt::Title,
                    t.text,
                );
                widgets::label(
                    ui,
                    "Leftover files from NVIDIA's standalone .run installer (/usr/bin/nvidia-uninstall or /var/lib/nvidia) conflict with package management and block safe updates.",
                    Txt::Body,
                    t.text,
                );
            });
        }

        let topology = model.dkms_matrix.as_ref().map(|m| m.topology);
        show_rustguard_offer_section(
            ui,
            &model.advice,
            &model.base.trinity,
            topology,
            profile,
            &t,
        );

        let cachyos_master_verdict = profile.map(shield::evaluate_shield::<CachyosNvidiaMasterApply>);
        let debian_nvidia_verdict = profile.map(shield::evaluate_shield::<DebianNvidiaApply>);
        let cachyos_master_blocked = cachyos_master_verdict.as_ref().and_then(|v| match v {
            ShieldVerdict::HardBlock {
                reason,
                recommended_alternative,
                ..
            } => Some((reason.clone(), *recommended_alternative)),
            ShieldVerdict::Hide { reason } => Some((reason.clone(), None)),
            _ => None,
        });

        if let Some((reason, alt)) = cachyos_master_blocked.as_ref() {
            widgets::notice(ui, Tone::Info, Icon::Shield, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(
                    ui,
                    "NVIDIA driver mutations blocked by RustGuard",
                    Txt::Title,
                    t.text,
                );
                widgets::label(ui, reason, Txt::Body, t.text_muted);
                if let Some(alt_text) = alt {
                    widgets::label(
                        ui,
                        format!("Recommended native path: {alt_text}"),
                        Txt::Small,
                        t.text_muted,
                    );
                }
            });
        } else if let Some(p) = profile
            && p.kind.is_ubuntu_family()
            && let Some(ShieldVerdict::HardBlock {
                block_code: "ubuntu-nvidia-lock",
                reason,
                ..
            }) = debian_nvidia_verdict.as_ref()
        {
            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(
                        ui,
                        "CachyOS NVIDIA Master active policy",
                        Txt::Title,
                        t.text,
                    );
                    widgets::badge(ui, "ubuntu-nvidia-lock", Tone::Neutral, Some(Icon::Lock));
                    widgets::badge(ui, "CachyOS Master enabled", Tone::Ok, Some(Icon::Check));
                });
                widgets::label(ui, reason, Txt::Small, t.text_muted);
                widgets::label(
                    ui,
                    "CachyOS NVIDIA Master replaces ubuntu-drivers / nvidia-driver-* cleanly with a managed APT pin and DKMS fallback for Ubuntu kernels.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        }

        if let Some(plan) = model.one_click.as_ref() {
            let needs_apply = !matches!(model.base.trinity.verdict, TrinityVerdict::Coherent)
                || model
                    .dkms_matrix
                    .as_ref()
                    .is_some_and(|m| !m.dkms_build_kernels.is_empty() || !m.ready)
                || !plan.dkms_modules_needing_sign.is_empty();

            if let Some(a) = show_one_click_and_mok_section(
                ui,
                plan,
                needs_apply,
                cachyos_master_blocked.as_ref().map(|(r, _)| r.as_str()),
                &t,
            ) {
                action = a;
            }
        }

        // Surface issues immediately; keep healthy technical tables tucked inside collapsed Details.
        let has_trinity_issue = matches!(
            model.base.trinity.verdict,
            TrinityVerdict::WaitForModules { .. }
                | TrinityVerdict::VersionMismatch { .. }
                | TrinityVerdict::MissingUserspace
                | TrinityVerdict::RunInstallerConflict
        );
        if has_trinity_issue
            && show_trinity_section(ui, &model.base.trinity, &t) == NvidiaPageAction::PlanFix
        {
            action = NvidiaFullAction::PlanFix;
        }

        if let Some(matrix) = model.dkms_matrix.as_ref()
            && !matrix.ready
        {
            widgets::section_cap(ui, i18n.get(Key::GUI_NV_PER_KERNEL_STATUS_CAP), false);
            show_dkms_matrix_list(ui, &matrix.entries, profile, &t);
        }

        let exp = widgets::expander(ui, i18n.get(Key::GUI_COMMON_DETAILS), state.details_open);
        help_card::attach(
            &exp,
            &HelpCardSpec {
                title: "NVIDIA technical matrix".to_owned(),
                plain_summary: "Shows detected GPU hardware, 32-bit multiarch runtime readiness, per-kernel module build status, and MOK signing steps.".to_owned(),
                badges: vec!["Details".to_owned(), "Read-only".to_owned()],
                tech_detail: None,
                related_command: Some("dkms status".to_owned()),
            },
        );
        if exp.clicked() {
            state.details_open = !state.details_open;
        }

        if state.details_open {
            show_hardware_summary(ui, &model.base.hardware, &t);
            show_multiarch_section(ui, &model.base.hardware, model.base.multiarch.as_ref(), &t);
            if let Some(matrix) = model.dkms_matrix.as_ref() {
                widgets::section_cap(ui, i18n.get(Key::GUI_NV_MATRIX_CAP), false);
                show_dkms_matrix_list(ui, &matrix.entries, profile, &t);
            } else if !model.base.trinity.per_kernel.is_empty() {
                widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_NV_PER_KERNEL_CAP),
        false,
    );
                show_per_kernel_list(ui, &model.base.trinity.per_kernel, profile, &t);
            }
            if let Some(plan) = model.one_click.as_ref() {
                show_mok_and_steps_details(ui, plan, &t);
            }
        }
    });

    action
}

fn show_rustguard_offer_section(
    ui: &mut Ui,
    advice: &RustGuardDriverAdvice,
    trinity: &TrinityReport,
    topology: Option<KernelTopology>,
    profile: Option<&DistroProfile>,
    t: &Tokens,
) {
    match advice {
        RustGuardDriverAdvice::NoNvidiaGpu => {
            widgets::list(ui, false, |ui| {
                widgets::row(
                    ui,
                    true,
                    true,
                    |ui| {
                        widgets::tile(ui, Icon::Gpu, Tone::Neutral, true, size::TILE);
                    },
                    |ui| {
                        widgets::label(
                ui,
                crate::tr(ui, debian_update_i18n::Key::GUI_NV_NO_GPU),
                Txt::Label,
                t.text,
            );
                    },
                    |ui| {
                        widgets::badge(ui, "Not present", Tone::Neutral, None);
                    },
                );
            });
        }
        RustGuardDriverAdvice::RefuseUseNouveau { reason, .. } => {
            widgets::notice(ui, Tone::Warn, Icon::Gpu, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(
                        ui,
                        "Legacy NVIDIA hardware: use nouveau",
                        Txt::Title,
                        t.text,
                    );
                    widgets::badge(ui, "Use nouveau", Tone::Warn, None);
                });
                widgets::label(ui, reason, Txt::Body, t.text);
            });
        }
        RustGuardDriverAdvice::BlockedIncompatibleMix { reason, .. } => {
            widgets::notice(ui, Tone::Bad, Icon::Shield, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(
                        ui,
                        "Incompatible multi-GPU configuration",
                        Txt::Title,
                        t.text,
                    );
                    widgets::badge(ui, "Blocked", Tone::Bad, Some(Icon::Bug));
                });
                widgets::label(ui, reason, Txt::Body, t.text);
            });
        }
        RustGuardDriverAdvice::Offer { offer, .. } => {
            show_approved_offer_row(ui, offer, trinity, topology, profile, t);
        }
    }
}

fn show_approved_offer_row(
    ui: &mut Ui,
    offer: &NvidiaDriverOffer,
    trinity: &TrinityReport,
    topology: Option<KernelTopology>,
    profile: Option<&DistroProfile>,
    t: &Tokens,
) {
    let (tone, icon, _, verdict_badge) = verdict_meta(&trinity.verdict);
    let sub = match trinity.userspace_version.as_deref() {
        Some(us) => format!("Approved driver: {} (installed {us})", offer.label),
        None => format!("Approved driver: {}", offer.label),
    };

    widgets::list(ui, false, |ui| {
        widgets::row(
            ui,
            true,
            false,
            |ui| {
                widgets::tile(ui, icon, tone, true, size::TILE);
            },
            |ui| {
                widgets::title_sub(ui, "RustGuard approved driver", Some(&sub), t);
            },
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::badge(ui, verdict_badge, tone, None);
                    widgets::badge(ui, &offer.label, Tone::Accent, Some(Icon::Shield));
                    if let Some(topo) = topology
                        && topo != KernelTopology::NoKernels
                    {
                        let topo_label = topology_badge_label(topo, profile);
                        widgets::badge(ui, &topo_label, Tone::Info, None);
                    }
                    if offer.oldest_card_wins {
                        widgets::badge(ui, "Oldest card wins", Tone::Warn, None);
                    }
                    if offer.requires_legacy_opt_in {
                        widgets::badge(ui, "Legacy opt-in", Tone::Warn, None);
                    }
                });
            },
        );
    });
}

fn show_one_click_and_mok_section(
    ui: &mut Ui,
    plan: &NvidiaOneClickPlan,
    needs_apply: bool,
    distro_blocked_reason: Option<&str>,
    t: &Tokens,
) -> Option<NvidiaFullAction> {
    let mut triggered = None;
    let action_allowed = plan.gate_open && distro_blocked_reason.is_none();

    match &plan.stage {
        NvidiaOneClickStage::Blocked { reason } => {
            // Avoid repeating the exact same notice when advice already showed a block card.
            if !plan.advice.is_blocked() {
                widgets::notice(ui, Tone::Bad, Icon::Shield, |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, "Driver action blocked by RustGuard", Txt::Title, t.text);
                    widgets::label(ui, reason, Txt::Body, t.text);
                });
            }
        }
        NvidiaOneClickStage::EnrollMokFirst { enroll_plan, .. } => {
            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::MD;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::tile(ui, Icon::Shield, Tone::Warn, true, size::TILE);
                    widgets::label_line(
                        ui,
                        "Secure Boot MOK setup required first",
                        Txt::Title,
                        t.text,
                    );
                    widgets::badge(ui, "MOK missing", Tone::Warn, None);
                });
                widgets::label(
                    ui,
                    "Secure Boot is enabled. Enroll your local MOK key once before installing signed NVIDIA modules:",
                    Txt::Body,
                    t.text_muted,
                );
                for (idx, step) in enroll_plan.reboot_instructions.iter().enumerate() {
                    widgets::label(ui, format!("{}. {step}", idx + 1), Txt::Small, t.text);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    ui.add_enabled_ui(action_allowed, |ui| {
                        let resp = widgets::button(
                            ui,
                            "Enroll MOK",
                            Some(Icon::Shield),
                            Kind::Primary,
                            Size::Normal,
                        )
                        .on_disabled_hover_text(
                            distro_blocked_reason.unwrap_or(
                                "MOK enrollment is currently read-only pending real-hardware verification.",
                            ),
                        );
                        help_card::attach(
                            &resp,
                            &HelpCardSpec {
                                title: "Enroll Machine Owner Key (MOK)".to_owned(),
                                plain_summary: "Queues your local Secure Boot signing key so UEFI MokManager can enroll it on the next reboot for signed NVIDIA modules.".to_owned(),
                                badges: vec!["Secure Boot".to_owned(), "MOK".to_owned()],
                                tech_detail: Some("Required once when Secure Boot is enabled so the kernel trusts locally signed DKMS modules.".to_owned()),
                                related_command: Some("mokutil --list-enrolled".to_owned()),
                            },
                        );
                        if resp.clicked() {
                            triggered = Some(NvidiaFullAction::EnrollMok);
                        }
                    });
                    if !plan.gate_open {
                        widgets::badge(ui, "Read-only", Tone::Neutral, Some(Icon::Lock));
                    }
                });
            });
        }
        NvidiaOneClickStage::AwaitMokReboot {
            reboot_instructions,
            ..
        } => {
            widgets::notice(ui, Tone::Info, Icon::Restart, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(ui, "MOK enrollment pending reboot", Txt::Title, t.text);
                    widgets::badge(ui, "Pending reboot", Tone::Info, None);
                });
                widgets::label(
                    ui,
                    "Restart your computer and finish these three steps before applying the NVIDIA driver:",
                    Txt::Body,
                    t.text,
                );
                for (idx, step) in reboot_instructions.iter().enumerate() {
                    widgets::label(ui, format!("{}. {step}", idx + 1), Txt::Small, t.text_muted);
                }
            });
        }
        NvidiaOneClickStage::ReadyToApplyBundle {
            requires_mok_signing,
            ..
        } => {
            // Quiet UI: if nothing is wrong and no build/signing is needed, say nothing extra.
            if !needs_apply {
                return None;
            }
            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::MD;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(ui, "Ready to apply NVIDIA driver", Txt::Title, t.text);
                    if *requires_mok_signing {
                        widgets::badge(ui, "MOK enrolled", Tone::Ok, Some(Icon::Check));
                    }
                });
                widgets::label(
                    ui,
                    "Builds verified local packages without root, then applies the update in one password prompt without purging working kernels on error.",
                    Txt::Body,
                    t.text_muted,
                );
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    ui.add_enabled_ui(action_allowed, |ui| {
                        let resp = widgets::button(
                            ui,
                            "Apply",
                            Some(Icon::Update),
                            Kind::Primary,
                            Size::Normal,
                        )
                        .on_disabled_hover_text(
                            distro_blocked_reason.unwrap_or(
                                "NVIDIA driver installation is currently read-only pending real-hardware verification.",
                            ),
                        );
                        help_card::attach(
                            &resp,
                            &HelpCardSpec {
                                title: "Apply NVIDIA driver bundle".to_owned(),
                                plain_summary: "Installs the RustGuard-matched NVIDIA userspace (amd64 + i386), prebuilt modules, and any needed DKMS builds in one safe transaction.".to_owned(),
                                badges: vec!["NVIDIA".to_owned(), "RustGuard".to_owned()],
                                tech_detail: Some("Never purges working kernels if a module build fails.".to_owned()),
                                related_command: None,
                            },
                        );
                        if resp.clicked() {
                            triggered = Some(NvidiaFullAction::Apply);
                        }
                    });
                    if !plan.gate_open {
                        widgets::badge(ui, "Read-only", Tone::Neutral, Some(Icon::Lock));
                    }
                });
            });
        }
    }

    triggered
}

fn dkms_action_badge(action: &DkmsKernelAction) -> (&'static str, Tone) {
    match action {
        DkmsKernelAction::UsePrebuiltVerified { .. } => ("CachyOS prebuilt", Tone::Ok),
        DkmsKernelAction::VerifyPrebuiltMismatch { .. } => ("Prebuilt mismatch", Tone::Bad),
        DkmsKernelAction::SkipAlreadyBuilt { .. } => ("DKMS ready", Tone::Ok),
        DkmsKernelAction::BuildDkms { .. } => ("DKMS build", Tone::Info),
        DkmsKernelAction::BlockedMissingHeaders => ("Headers missing", Tone::Bad),
        DkmsKernelAction::RefusedRcKernel => ("RC (no DKMS)", Tone::Warn),
    }
}

fn show_dkms_matrix_list(
    ui: &mut Ui,
    entries: &[DkmsMatrixEntry],
    profile: Option<&DistroProfile>,
    t: &Tokens,
) {
    if entries.is_empty() {
        return;
    }
    let stock_label = stock_distro_badge_label(profile);
    widgets::list(ui, false, |ui| {
        for (idx, entry) in entries.iter().enumerate() {
            let (action_label, action_tone) = dkms_action_badge(&entry.action);
            let is_ok = matches!(
                entry.action,
                DkmsKernelAction::UsePrebuiltVerified { .. }
                    | DkmsKernelAction::SkipAlreadyBuilt { .. }
            );
            widgets::row(
                ui,
                idx == 0,
                is_ok,
                |ui| {
                    widgets::tile(ui, Icon::Kernel, action_tone, false, size::TILE);
                },
                |ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, &entry.kernel_release, Txt::Label, t.text);
                            if entry.is_cachyos {
                                widgets::badge(ui, "CachyOS", Tone::Info, None);
                            } else {
                                widgets::badge(ui, &stock_label, Tone::Neutral, None);
                            }
                            if entry.is_rc {
                                widgets::badge(ui, "RC", Tone::Warn, None);
                            }
                        });
                        if !is_ok {
                            widgets::label(ui, &entry.reason, Txt::Small, t.text_muted);
                        }
                    });
                },
                |ui| {
                    widgets::badge(ui, action_label, action_tone, None);
                },
            );
        }
    });
}

fn show_mok_and_steps_details(ui: &mut Ui, plan: &NvidiaOneClickPlan, t: &Tokens) {
    widgets::section_cap(ui, "Secure Boot and transaction details", false);
    let sb_label = match plan.secure_boot {
        SecureBoot::Enabled => "Secure Boot enabled",
        SecureBoot::Disabled => "Secure Boot disabled",
        SecureBoot::Unknown => "Secure Boot unknown",
    };
    let mok_label = match plan.mok_state {
        MokState::NotNeeded => "MOK not needed",
        MokState::Enrolled => "MOK enrolled",
        MokState::Pending => "MOK pending",
        MokState::Missing => "MOK missing",
        MokState::Unknown => "MOK unknown",
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            widgets::badge(ui, sb_label, Tone::Neutral, Some(Icon::Shield));
            widgets::badge(ui, mok_label, Tone::Neutral, None);
        });
        if !plan.unprivileged_steps.is_empty() {
            widgets::label(ui, "Unprivileged preparation", Txt::Label, t.text);
            for step in &plan.unprivileged_steps {
                widgets::label(ui, format!("- {step}"), Txt::Small, t.text_muted);
            }
        }
        if !plan.privileged_steps.is_empty() {
            widgets::label(ui, "Single-password helper transaction", Txt::Label, t.text);
            for step in &plan.privileged_steps {
                widgets::label(ui, format!("- {step}"), Txt::Small, t.text_muted);
            }
        }
    });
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
    fn nvidia_page_renders_coherent_cachyos_and_debian() {
        let model = NvidiaPageModel {
            hardware: NvidiaHardware {
                pci_gpu_present: true,
                loaded_version: Some("620.70.06".to_owned()),
                modeset_enabled: Some(true),
                run_installer_detected: false,
            },
            multiarch: Some(MultiarchStatus {
                i386_enabled: true,
                nvidia_i386_libs_installed: true,
                missing_i386_libs: Vec::new(),
                steam_ready_note: "i386 multiarch is enabled and 32-bit NVIDIA runtime libraries are installed; ready for 32-bit applications such as Steam.".to_owned(),
            }),
            trinity: TrinityReport {
                verdict: TrinityVerdict::Coherent,
                userspace_version: Some("620.70.06".to_owned()),
                per_kernel: vec![
                    KernelModulePlan {
                        kernel_release: "6.18.2-2-cachyos".to_owned(),
                        is_cachyos: true,
                        required_source: ModuleSource::CachyOsPrebuilt,
                        module_present: true,
                        module_version: Some("620.70.06".to_owned()),
                        ok: true,
                        reason: "CachyOS prebuilt module matches userspace version 620.70.06"
                            .to_owned(),
                    },
                    KernelModulePlan {
                        kernel_release: "6.12.48+deb13-amd64".to_owned(),
                        is_cachyos: false,
                        required_source: ModuleSource::Dkms,
                        module_present: true,
                        module_version: Some("620.70.06".to_owned()),
                        ok: true,
                        reason: "DKMS module matches userspace version 620.70.06".to_owned(),
                    },
                ],
                summary: "NVIDIA driver 620.70.06 is coherent across userspace and all 2 installed kernel(s).".to_owned(),
            },
        };

        let mut h = Harness::builder()
            .with_size([960.0, 1000.0])
            .build_ui(move |ui| {
                let action = show_nvidia_page(ui, &model);
                assert_eq!(action, NvidiaPageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "PCI GPU detected")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "Coherent").is_some());
        assert!(h.query_by_role_and_label(Role::Label, "CachyOS").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Stock Debian")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "CachyOS prebuilt")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "DKMS").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "i386 enabled")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("currently read-only pending")
                .is_none(),
            "coherent page should not display a read-only gate banner"
        );
    }

    #[test]
    fn nvidia_page_renders_run_conflict_and_version_mismatch() {
        const { assert!(NVIDIA_INSTALL_OPEN) };

        let model = NvidiaPageModel {
            hardware: NvidiaHardware {
                pci_gpu_present: true,
                loaded_version: Some("620.60.01".to_owned()),
                modeset_enabled: Some(false),
                run_installer_detected: true,
            },
            multiarch: Some(MultiarchStatus {
                i386_enabled: true,
                nvidia_i386_libs_installed: false,
                missing_i386_libs: vec!["libglx-nvidia0:i386".to_owned()],
                steam_ready_note: "i386 multiarch is enabled, but 32-bit NVIDIA runtime libraries are missing (libglx-nvidia0:i386).".to_owned(),
            }),
            trinity: TrinityReport {
                verdict: TrinityVerdict::VersionMismatch {
                    userspace: "620.70.06".to_owned(),
                    mismatches: vec![("6.12.48+deb13-amd64".to_owned(), "620.60.01".to_owned())],
                },
                userspace_version: Some("620.70.06".to_owned()),
                per_kernel: vec![KernelModulePlan {
                    kernel_release: "6.12.48+deb13-amd64".to_owned(),
                    is_cachyos: false,
                    required_source: ModuleSource::Dkms,
                    module_present: true,
                    module_version: Some("620.60.01".to_owned()),
                    ok: false,
                    reason: "DKMS module version 620.60.01 does not match userspace version 620.70.06".to_owned(),
                }],
                summary: "NVIDIA version mismatch: userspace is 620.70.06, but kernel modules differ (6.12.48+deb13-amd64=620.60.01); blocking update to prevent a broken display.".to_owned(),
            },
        };

        let mut h = Harness::builder()
            .with_size([960.0, 1100.0])
            .build_ui(move |ui| {
                let _ = show_nvidia_page(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, ".run conflict")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Version mismatch")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "Mismatch").is_some());
        let plan_btn = h
            .query_by_role_and_label(Role::Button, "Plan driver fix")
            .expect("Plan driver fix button present");
        assert!(
            !plan_btn.accesskit_node().is_disabled(),
            "Plan driver fix must be enabled when NVIDIA_INSTALL_OPEN is true"
        );
    }

    #[test]
    fn nvidia_page_renders_no_nvidia_hardware_empty_state() {
        let model = NvidiaPageModel {
            hardware: NvidiaHardware::default(),
            multiarch: None,
            trinity: TrinityReport {
                verdict: TrinityVerdict::NoNvidiaHardware,
                userspace_version: None,
                per_kernel: Vec::new(),
                summary: "No NVIDIA GPU, kernel module, or driver packages detected.".to_owned(),
            },
        };

        let mut h = Harness::builder()
            .with_size([900.0, 800.0])
            .build_ui(move |ui| {
                let action = show_nvidia_page(ui, &model);
                assert_eq!(action, NvidiaPageAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "No NVIDIA PCI GPU")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Not present")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Plan driver fix")
                .is_none()
        );
    }

    #[test]
    fn nvidia_full_page_quiet_when_coherent_and_expands_details() {
        use debian_update_core::cachyos::CpuLevel;
        use debian_update_core::kernel::KernelRelease;
        use debian_update_core::nvidia::{
            KernelDkmsObservation, NvidiaOneClickInput, PciNvidiaGpu, advise_driver_for_hardware,
            classify_pci_device_id, plan_dkms_kernel_matrix, plan_nvidia_one_click_flow,
        };
        use debian_update_core::runner::{Cmd, CommandRunner, Output};
        use debian_update_core::sysroot::SysRoot;
        use std::io;
        use std::path::PathBuf;

        struct NoopRunner;
        impl CommandRunner for NoopRunner {
            fn run(&self, _cmd: &Cmd) -> io::Result<Output> {
                Err(io::Error::new(io::ErrorKind::NotFound, "unused"))
            }
        }

        let gpu = PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x2684,
            generation: classify_pci_device_id(0x2684),
        };
        let obs = vec![
            KernelDkmsObservation {
                kernel: KernelRelease::parse("7.3.5-2-cachyos").expect("cachyos"),
                headers_present: true,
                prebuilt_module_version: Some("620.73.04".to_owned()),
                cachyos_ships_prebuilt: true,
                dkms_built_version: None,
            },
            KernelDkmsObservation {
                kernel: KernelRelease::parse("6.12.48+deb13-amd64").expect("debian"),
                headers_present: true,
                prebuilt_module_version: None,
                cachyos_ships_prebuilt: false,
                dkms_built_version: Some("620.73.04".to_owned()),
            },
        ];
        let matrix = plan_dkms_kernel_matrix("620.73.04", &obs).expect("matrix");
        let root = SysRoot::at(PathBuf::from("/nonexistent-test-root"));
        let one_click = plan_nvidia_one_click_flow(
            &root,
            &NoopRunner,
            &NvidiaOneClickInput {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    loaded_version: Some("620.73.04".to_owned()),
                    modeset_enabled: Some(true),
                    run_installer_detected: false,
                },
                pci_gpus: vec![gpu.clone()],
                cpu_level: CpuLevel::Znver4,
                driver_version: "620.73.04".to_owned(),
                kernels: obs,
                include_i386: true,
                allow_legacy_470xx: false,
                secure_boot: SecureBoot::Disabled,
                mok_state: MokState::NotNeeded,
                mok_keypair: None,
                dkms_available: true,
                enrolled_mok_cns: None,
                manifest_path: PathBuf::from("/var/cache/debian-update/nvidia.json"),
                manifest_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            },
        );

        let model = NvidiaFullModel {
            base: NvidiaPageModel {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    loaded_version: Some("620.73.04".to_owned()),
                    modeset_enabled: Some(true),
                    run_installer_detected: false,
                },
                multiarch: None,
                trinity: TrinityReport {
                    verdict: TrinityVerdict::Coherent,
                    userspace_version: Some("620.73.04".to_owned()),
                    per_kernel: Vec::new(),
                    summary: "Coherent".to_owned(),
                },
            },
            advice: advise_driver_for_hardware(&[gpu]),
            dkms_matrix: Some(matrix),
            one_click: Some(one_click),
        };

        // 1. Collapsed by default: quiet summary + RustGuard offer + no noisy Apply button.
        let collapsed_model = model.clone();
        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut state = NvidiaFullState::default();
                let act = show_nvidia_page_full(ui, &collapsed_model, &mut state);
                assert_eq!(act, NvidiaFullAction::None);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(
            h.query_by_role_and_label(Role::Label, "nvidia-open (620.x)")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "Coherent").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Hybrid Debian + CachyOS")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Details").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Apply").is_none(),
            "quiet UI should not show Apply when already coherent"
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "CachyOS prebuilt")
                .is_none(),
            "per-kernel details stay hidden while collapsed"
        );

        // 2. Expanded Details shows DKMS-vs-prebuilt per-kernel rows.
        let mut h_open = Harness::builder()
            .with_size([960.0, 1200.0])
            .build_ui(move |ui| {
                let mut state = NvidiaFullState { details_open: true };
                let _ = show_nvidia_page_full(ui, &model, &mut state);
            });
        h_open.run();
        assert_all_controls_named(&h_open);
        assert!(
            h_open
                .query_by_role_and_label(Role::Label, "CachyOS prebuilt")
                .is_some()
        );
        assert!(
            h_open
                .query_by_role_and_label(Role::Label, "DKMS ready")
                .is_some()
        );
    }

    #[test]
    fn nvidia_full_page_shows_mok_wizard_apply_and_refusals() {
        use debian_update_core::cachyos::CpuLevel;
        use debian_update_core::kernel::KernelRelease;
        use debian_update_core::nvidia::{
            KernelDkmsObservation, NvidiaOneClickInput, PciNvidiaGpu, advise_driver_for_hardware,
            classify_pci_device_id, plan_dkms_kernel_matrix, plan_nvidia_one_click_flow,
        };
        use debian_update_core::runner::{Cmd, CommandRunner, Output};
        use debian_update_core::sysroot::SysRoot;
        use std::io;
        use std::path::PathBuf;

        struct NoopRunner;
        impl CommandRunner for NoopRunner {
            fn run(&self, _cmd: &Cmd) -> io::Result<Output> {
                Err(io::Error::new(io::ErrorKind::NotFound, "unused"))
            }
        }

        let gtx1080 = PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x1b80,
            generation: classify_pci_device_id(0x1b80),
        };
        let deb_only = vec![KernelDkmsObservation {
            kernel: KernelRelease::parse("6.12.48+deb13-amd64").expect("debian"),
            headers_present: true,
            prebuilt_module_version: None,
            cachyos_ships_prebuilt: false,
            dkms_built_version: None,
        }];
        let matrix = plan_dkms_kernel_matrix("580.196.07", &deb_only).expect("matrix");
        let root = SysRoot::at(PathBuf::from("/nonexistent-test-root"));

        // A. Secure Boot Enabled + MOK Missing -> 3-step MOK wizard + Enroll MOK button (disabled)
        let mok_plan = plan_nvidia_one_click_flow(
            &root,
            &NoopRunner,
            &NvidiaOneClickInput {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    ..NvidiaHardware::default()
                },
                pci_gpus: vec![gtx1080.clone()],
                cpu_level: CpuLevel::V3,
                driver_version: "580.196.07".to_owned(),
                kernels: deb_only.clone(),
                include_i386: true,
                allow_legacy_470xx: false,
                secure_boot: SecureBoot::Enabled,
                mok_state: MokState::Missing,
                mok_keypair: None,
                dkms_available: true,
                enrolled_mok_cns: None,
                manifest_path: PathBuf::from("/var/cache/debian-update/nvidia.json"),
                manifest_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            },
        );
        let mok_model = NvidiaFullModel {
            base: NvidiaPageModel {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    ..NvidiaHardware::default()
                },
                multiarch: None,
                trinity: TrinityReport {
                    verdict: TrinityVerdict::MissingUserspace,
                    userspace_version: None,
                    per_kernel: Vec::new(),
                    summary: "Userspace driver missing.".to_owned(),
                },
            },
            advice: advise_driver_for_hardware(std::slice::from_ref(&gtx1080)),
            dkms_matrix: Some(matrix.clone()),
            one_click: Some(mok_plan),
        };
        let mut h_mok = Harness::builder()
            .with_size([960.0, 1100.0])
            .build_ui(move |ui| {
                let mut state = NvidiaFullState::default();
                let _ = show_nvidia_page_full(ui, &mok_model, &mut state);
            });
        h_mok.run();
        assert_all_controls_named(&h_mok);
        assert!(
            h_mok
                .query_by_role_and_label(Role::Label, "580xx")
                .is_some()
        );
        assert!(
            h_mok
                .query_by_role_and_label(Role::Label, "Standalone Debian")
                .is_some()
        );
        let enroll_btn = h_mok
            .query_by_role_and_label(Role::Button, "Enroll MOK")
            .expect("Enroll MOK button");
        assert!(!enroll_btn.accesskit_node().is_disabled());

        // B. Secure Boot Disabled + missing DKMS build -> Apply button (disabled while gate closed)
        let apply_plan = plan_nvidia_one_click_flow(
            &root,
            &NoopRunner,
            &NvidiaOneClickInput {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    ..NvidiaHardware::default()
                },
                pci_gpus: vec![gtx1080.clone()],
                cpu_level: CpuLevel::V3,
                driver_version: "580.196.07".to_owned(),
                kernels: deb_only,
                include_i386: false,
                allow_legacy_470xx: false,
                secure_boot: SecureBoot::Disabled,
                mok_state: MokState::NotNeeded,
                mok_keypair: None,
                dkms_available: true,
                enrolled_mok_cns: None,
                manifest_path: PathBuf::from("/var/cache/debian-update/nvidia.json"),
                manifest_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            },
        );
        let apply_model = NvidiaFullModel {
            base: NvidiaPageModel {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    ..NvidiaHardware::default()
                },
                multiarch: None,
                trinity: TrinityReport {
                    verdict: TrinityVerdict::WaitForModules {
                        missing_kernels: vec!["6.12.48+deb13-amd64".to_owned()],
                    },
                    userspace_version: Some("580.196.07".to_owned()),
                    per_kernel: Vec::new(),
                    summary: "Waiting for DKMS module.".to_owned(),
                },
            },
            advice: advise_driver_for_hardware(&[gtx1080]),
            dkms_matrix: Some(matrix),
            one_click: Some(apply_plan),
        };
        let mut h_apply = Harness::builder()
            .with_size([960.0, 1100.0])
            .build_ui(move |ui| {
                let mut state = NvidiaFullState::default();
                let _ = show_nvidia_page_full(ui, &apply_model, &mut state);
            });
        h_apply.run();
        assert_all_controls_named(&h_apply);
        let apply_btn = h_apply
            .query_by_role_and_label(Role::Button, "Apply")
            .expect("Apply button");
        assert!(!apply_btn.accesskit_node().is_disabled());

        // C. Fermi legacy card -> Use nouveau refusal, zero Apply button
        let fermi = PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x1080,
            generation: classify_pci_device_id(0x1080),
        };
        let legacy_model = NvidiaFullModel {
            base: NvidiaPageModel {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    ..NvidiaHardware::default()
                },
                multiarch: None,
                trinity: TrinityReport {
                    verdict: TrinityVerdict::NoNvidiaHardware,
                    userspace_version: None,
                    per_kernel: Vec::new(),
                    summary: "Legacy card".to_owned(),
                },
            },
            advice: advise_driver_for_hardware(&[fermi]),
            dkms_matrix: None,
            one_click: None,
        };
        let mut h_legacy = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut state = NvidiaFullState::default();
                let _ = show_nvidia_page_full(ui, &legacy_model, &mut state);
            });
        h_legacy.run();
        assert_all_controls_named(&h_legacy);
        assert!(
            h_legacy
                .query_by_role_and_label(Role::Label, "Use nouveau")
                .is_some()
        );
        assert!(
            h_legacy
                .query_by_role_and_label(Role::Button, "Apply")
                .is_none()
        );
    }

    #[test]
    fn nvidia_page_allows_cachyos_master_on_ubuntu_noble_and_blocks_popos() {
        use debian_update_core::cachyos::CpuLevel;
        use debian_update_core::kernel::KernelRelease;
        use debian_update_core::nvidia::{
            KernelDkmsObservation, NvidiaOneClickInput, PciNvidiaGpu, advise_driver_for_hardware,
            classify_pci_device_id, plan_dkms_kernel_matrix, plan_nvidia_one_click_flow,
        };
        use debian_update_core::runner::{Cmd, CommandRunner, Output};
        use debian_update_core::sysroot::SysRoot;
        use debian_update_core::testkit::TempDir;
        use std::io;
        use std::path::PathBuf;

        struct NoopRunner;
        impl CommandRunner for NoopRunner {
            fn run(&self, _cmd: &Cmd) -> io::Result<Output> {
                Err(io::Error::new(io::ErrorKind::NotFound, "unused"))
            }
        }

        let gtx1080 = PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x1b80,
            generation: classify_pci_device_id(0x1b80),
        };
        let obs = vec![KernelDkmsObservation {
            kernel: KernelRelease::parse("6.8.0-45-generic").expect("kernel"),
            headers_present: true,
            prebuilt_module_version: None,
            cachyos_ships_prebuilt: false,
            dkms_built_version: None,
        }];
        let matrix = plan_dkms_kernel_matrix("580.196.07", &obs).expect("matrix");
        let empty_root = SysRoot::at(PathBuf::from("/nonexistent-test-root"));
        let plan = plan_nvidia_one_click_flow(
            &empty_root,
            &NoopRunner,
            &NvidiaOneClickInput {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    ..NvidiaHardware::default()
                },
                pci_gpus: vec![gtx1080.clone()],
                cpu_level: CpuLevel::V3,
                driver_version: "580.196.07".to_owned(),
                kernels: obs,
                include_i386: false,
                allow_legacy_470xx: false,
                secure_boot: SecureBoot::Disabled,
                mok_state: MokState::Enrolled,
                mok_keypair: None,
                dkms_available: true,
                enrolled_mok_cns: None,
                manifest_path: PathBuf::from("/var/cache/debian-update/nvidia.json"),
                manifest_sha256: "a".repeat(64),
            },
        );
        let model = NvidiaFullModel {
            base: NvidiaPageModel {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    ..NvidiaHardware::default()
                },
                multiarch: None,
                trinity: TrinityReport {
                    verdict: TrinityVerdict::WaitForModules {
                        missing_kernels: vec!["6.8.0-45-generic".to_owned()],
                    },
                    userspace_version: Some("580.196.07".to_owned()),
                    per_kernel: Vec::new(),
                    summary: "Waiting for DKMS module.".to_owned(),
                },
            },
            advice: advise_driver_for_hardware(&[gtx1080]),
            dkms_matrix: Some(matrix),
            one_click: Some(plan),
        };

        let noble_tmp = TempDir::new("nv-noble").expect("tmp");
        let noble_root = SysRoot::at(noble_tmp.path());
        std::fs::create_dir_all(noble_root.path("/etc")).expect("mkdir");
        std::fs::write(
            noble_root.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        )
        .expect("os-release");
        let noble_profile = DistroProfile::detect(&noble_root);
        let model_noble = model.clone();
        let mut h_noble = Harness::builder()
            .with_size([960.0, 1100.0])
            .build_ui(move |ui| {
                let mut state = NvidiaFullState {
                    details_open: true,
                    ..NvidiaFullState::default()
                };
                let _ = show_nvidia_page_full_with_profile(
                    ui,
                    &model_noble,
                    &mut state,
                    Some(&noble_profile),
                );
            });
        h_noble.run();
        assert_all_controls_named(&h_noble);
        assert!(
            h_noble
                .query_by_role_and_label(Role::Label, "CachyOS Master enabled")
                .is_some()
        );
        let apply_btn = h_noble
            .query_by_role_and_label(Role::Button, "Apply")
            .expect("Apply button");
        assert!(!apply_btn.accesskit_node().is_disabled());

        let pop_tmp = TempDir::new("nv-popos").expect("tmp");
        let pop_root = SysRoot::at(pop_tmp.path());
        std::fs::create_dir_all(pop_root.path("/etc/kernelstub")).expect("mkdir");
        std::fs::write(
            pop_root.path("/etc/os-release"),
            "ID=pop\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Pop!_OS 24.04 LTS\"\n",
        )
        .expect("os-release");
        std::fs::write(pop_root.path("/etc/kernelstub/configuration"), "{}").expect("cfg");
        let pop_profile = DistroProfile::detect(&pop_root);
        let mut h_pop = Harness::builder()
            .with_size([960.0, 1100.0])
            .build_ui(move |ui| {
                let mut state = NvidiaFullState {
                    details_open: true,
                    ..NvidiaFullState::default()
                };
                let _ = show_nvidia_page_full_with_profile(
                    ui,
                    &model,
                    &mut state,
                    Some(&pop_profile),
                );
            });
        h_pop.run();
        assert_all_controls_named(&h_pop);
        let pop_apply = h_pop
            .query_by_role_and_label(Role::Button, "Apply")
            .expect("Apply button");
        assert!(pop_apply.accesskit_node().is_disabled());
    }

    #[test]
    fn nvidia_page_uses_kubuntu_stock_and_standalone_labels() {
        use debian_update_core::kernel::KernelRelease;
        use debian_update_core::nvidia::{
            KernelDkmsObservation, PciNvidiaGpu, advise_driver_for_hardware,
            classify_pci_device_id, plan_dkms_kernel_matrix,
        };
        use debian_update_core::sysroot::SysRoot;
        use debian_update_core::testkit::TempDir;

        let kubuntu_tmp = TempDir::new("nv-kubuntu").expect("tmp");
        let kubuntu_root = SysRoot::at(kubuntu_tmp.path());
        std::fs::create_dir_all(kubuntu_root.path("/etc")).expect("mkdir");
        std::fs::create_dir_all(kubuntu_root.path("/var/lib/dpkg")).expect("mkdir dpkg");
        std::fs::write(
            kubuntu_root.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"26.10\"\nVERSION_CODENAME=stonking\nPRETTY_NAME=\"Ubuntu 26.10\"\n",
        )
        .expect("os-release");
        std::fs::write(
            kubuntu_root.path("/var/lib/dpkg/status"),
            "Package: kubuntu-desktop\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n",
        )
        .expect("status");
        let kubuntu_profile = DistroProfile::detect(&kubuntu_root);

        let gtx1080 = PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x1b80,
            generation: classify_pci_device_id(0x1b80),
        };
        let obs = vec![KernelDkmsObservation {
            kernel: KernelRelease::parse("7.3.0-11-generic").expect("kernel"),
            headers_present: true,
            prebuilt_module_version: None,
            cachyos_ships_prebuilt: false,
            dkms_built_version: None,
        }];
        let matrix = plan_dkms_kernel_matrix("580.196.07", &obs).expect("matrix");
        let model = NvidiaFullModel {
            base: NvidiaPageModel {
                hardware: NvidiaHardware {
                    pci_gpu_present: true,
                    ..NvidiaHardware::default()
                },
                multiarch: None,
                trinity: TrinityReport {
                    verdict: TrinityVerdict::WaitForModules {
                        missing_kernels: vec!["7.3.0-11-generic".to_owned()],
                    },
                    userspace_version: Some("580.196.07".to_owned()),
                    per_kernel: Vec::new(),
                    summary: "Waiting for DKMS module.".to_owned(),
                },
            },
            advice: advise_driver_for_hardware(&[gtx1080]),
            dkms_matrix: Some(matrix),
            one_click: None,
        };

        let mut h = Harness::builder()
            .with_size([960.0, 1100.0])
            .build_ui(move |ui| {
                let mut state = NvidiaFullState {
                    details_open: true,
                    ..NvidiaFullState::default()
                };
                let _ = show_nvidia_page_full_with_profile(
                    ui,
                    &model,
                    &mut state,
                    Some(&kubuntu_profile),
                );
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(
            h.query_by_role_and_label(Role::Label, "Standalone Kubuntu")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Stock Kubuntu")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Standalone Debian")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Stock Debian")
                .is_none()
        );
    }
}
