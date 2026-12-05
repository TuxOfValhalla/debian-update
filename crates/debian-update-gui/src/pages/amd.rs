//! Read-only AMD Graphics and Optional ROCm Compute view for embedding in Doctor tabs
//! (Phase 2 of `docs/research/mesa_rocm_amd_debian.md` §6.4).
//!
//! Strictly read-only: omits page-level `head()` chrome so it embeds cleanly inside
//! `Page::Doctor` tabs, returns [`AmdViewAction`] intent values, and never executes
//! shell commands. Every colour comes from [`theme::Tokens`].

use debian_update_core::amd::{AmdComputeRecommendation, AmdHardwareReport};
use eframe::egui::{Align, Id, Layout, Ui};

use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Read-only view model rendered by [`show_amd_graphics_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AmdGraphicsViewModel {
    /// Passively probed AMD PCI hardware, Mesa multiarch parity, ROCm, and `dmem` state.
    pub report: AmdHardwareReport,
    /// Optional installed Debian Mesa version string (e.g. `26.2.6-1`).
    pub mesa_version: Option<String>,
    /// Optional running Linux kernel release string (e.g. `7.3.5-amd64`).
    pub running_kernel: Option<String>,
}

/// Intent returned by [`show_amd_graphics_view`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdViewAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only AMD graphics hardware probe.
    Refresh,
}

fn details_open(ui: &Ui, id: Id) -> bool {
    ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
}

fn toggle_details(ui: &Ui, id: Id, current: bool) {
    ui.data_mut(|d| d.insert_temp(id, !current));
}

fn collect_alerts(report: &AmdHardwareReport) -> Vec<String> {
    let mut alerts = Vec::new();
    if report.amdgpu_dkms_installed {
        alerts.push(
            "Out-of-tree amdgpu-dkms or amdgpu-core package is installed and conflicts with Debian's in-tree amdgpu kernel driver."
                .to_owned(),
        );
    }
    if !report.foreign_amd_repos.is_empty() {
        alerts.push(format!(
            "Foreign AMD/Mesa APT repository configured ({}). Debian testing/sid requires native Debian Mesa and kernel drivers.",
            report.foreign_amd_repos.join(", ")
        ));
    }
    if report.mesa_multiarch_coherent == Some(false) {
        alerts.push(
            "32-bit (:i386) Mesa multiarch libraries are missing or out of lockstep with :amd64; Steam and 32-bit Vulkan/OpenGL apps may fail."
                .to_owned(),
        );
    }
    if !report.firmware_installed {
        alerts.push(
            "firmware-amd-graphics is not installed; AMD GPUs require Debian non-free-firmware microcode for full acceleration."
                .to_owned(),
        );
    }
    if report.libamdhip64_5_broken {
        alerts.push(
            "Broken legacy libamdhip64-5 or conflicting OpenCL ICD state detected (rocm-opencl-icd conflicts with mesa-opencl-icd)."
                .to_owned(),
        );
    }
    if !report.global_rocm_ld_so_conf.is_empty() {
        alerts.push(format!(
            "Global /opt/rocm linker configuration detected ({}) which can shadow Debian system libraries.",
            report.global_rocm_ld_so_conf.join(", ")
        ));
    }
    alerts
}

fn has_severe_conflict(report: &AmdHardwareReport) -> bool {
    report.amdgpu_dkms_installed
        || !report.foreign_amd_repos.is_empty()
        || report.libamdhip64_5_broken
        || !report.global_rocm_ld_so_conf.is_empty()
}

fn driver_badge(report: &AmdHardwareReport) -> (String, Tone, Option<Icon>) {
    if report.gpus.is_empty() {
        return ("No AMD GPU".to_owned(), Tone::Neutral, None);
    }
    if report
        .gpus
        .iter()
        .all(|g| g.kernel_driver.as_deref() == Some("amdgpu"))
    {
        return ("amdgpu".to_owned(), Tone::Ok, Some(Icon::Check));
    }
    if let Some(driver) = report
        .gpus
        .iter()
        .find_map(|g| g.kernel_driver.as_deref())
        .filter(|d| *d != "amdgpu")
    {
        return (driver.to_owned(), Tone::Warn, None);
    }
    ("unbound".to_owned(), Tone::Warn, None)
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

/// Renders the read-only AMD Graphics and optional ROCm compute guidance view.
pub fn show_amd_graphics_view(ui: &mut Ui, model: &AmdGraphicsViewModel) -> AmdViewAction {
    let t = theme::tokens_of(ui);
    let mut action = AmdViewAction::None;
    let report = &model.report;

    ui.spacing_mut().item_spacing.y = space::LG;

    if report.gpus.is_empty() && !report.has_amd_relevance() {
        widgets::card(ui, widgets::pad(), radius::LG, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = space::LG;
                widgets::tile(ui, Icon::Gpu, Tone::Neutral, true, size::TILE);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let refresh =
                        widgets::button(ui, "Refresh", Some(Icon::Restart), Kind::Ghost, Size::Small);
                    help_card::attach(
                        &refresh,
                        &help_spec(
                            "Refresh AMD graphics status",
                            "Re-scans PCI display adapters, Mesa libraries, and optional ROCm packages without modifying your system.",
                            &["AMD", "Read-only"],
                            Some("Checks sysfs PCI devices, dpkg multiarch Mesa status, and /dev/kfd."),
                            Some("lspci -nnk | grep -A3 -i 'vga\\|display'"),
                        ),
                    );
                    if refresh.clicked() {
                        action = AmdViewAction::Refresh;
                    }
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        widgets::label(ui, "No AMD graphics hardware detected", Txt::Title, t.text);
                        widgets::label(
                            ui,
                            "No AMD PCI display controllers or AMD/ROCm configuration conflicts were found on this host.",
                            Txt::Body,
                            t.text_muted,
                        );
                    });
                });
            });
        });
        return action;
    }

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::label_line(ui, "AMD graphics", Txt::Title, t.text);
        let refresh = widgets::button(ui, "Refresh", Some(Icon::Restart), Kind::Ghost, Size::Small);
        help_card::attach(
            &refresh,
            &help_spec(
                "Refresh AMD graphics status",
                "Re-scans your AMD GPU driver, 32-bit Mesa compatibility, and optional compute libraries without making changes.",
                &["AMD", "Read-only"],
                Some("Inspects sysfs PCI devices, Mesa :i386 parity, /dev/kfd, dmem cgroups, and OpenCL ICDs."),
                Some("lspci -nnk | grep -A3 -i 'vga\\|display'"),
            ),
        );
        if refresh.clicked() {
            action = AmdViewAction::Refresh;
        }
    });

    let alerts = collect_alerts(report);
    if !alerts.is_empty() {
        let tone = if has_severe_conflict(report) {
            Tone::Bad
        } else {
            Tone::Warn
        };
        widgets::notice(ui, tone, Icon::Bug, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(ui, "AMD graphics attention required", Txt::Title, t.text);
            for alert in &alerts {
                widgets::label(ui, alert, Txt::Body, t.text);
            }
        });
    }

    show_status_card(ui, model, alerts.is_empty(), &t);
    show_compute_guidance_card(ui, report.recommendation, &t);

    action
}

fn show_status_card(ui: &mut Ui, model: &AmdGraphicsViewModel, healthy: bool, t: &Tokens) {
    let report = &model.report;
    let tile_tone = if healthy {
        Tone::Ok
    } else if has_severe_conflict(report) {
        Tone::Bad
    } else {
        Tone::Warn
    };

    let details_id = Id::unique("doctor-amd-details");
    let open = details_open(ui, details_id);

    let (drv_label, drv_tone, drv_icon) = driver_badge(report);
    let (mesa_label, mesa_tone, mesa_icon) = match report.mesa_multiarch_coherent {
        Some(true) => ("Mesa :i386 coherent", Tone::Ok, Some(Icon::Check)),
        Some(false) => ("Mesa :i386 missing", Tone::Warn, None),
        None => ("Mesa :i386 not enabled", Tone::Neutral, None),
    };
    let (dmem_label, dmem_tone, dmem_icon) = if report.dmem_cgroup_active {
        ("dmem active", Tone::Ok, Some(Icon::Check))
    } else {
        ("dmem absent", Tone::Neutral, None)
    };
    let (kfd_label, kfd_tone, kfd_icon) = if report.kfd_present {
        ("KFD ready", Tone::Ok, Some(Icon::Check))
    } else {
        ("KFD absent", Tone::Neutral, None)
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Gpu, tile_tone, true, size::TILE);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                let details_btn = widgets::expander(ui, "Details", open);
                help_card::attach(
                    &details_btn,
                    &help_spec(
                        "AMD hardware & driver details",
                        "Shows detected AMD PCI devices, OpenCL runtime files, HSA architecture overrides, and installed Debian ROCm packages.",
                        &["AMD", "Diagnostics"],
                        Some("Inspects PCI slots, /etc/OpenCL/vendors/*.icd, HSA_OVERRIDE_GFX_VERSION, and video/render group membership."),
                        Some("lspci -nnk | grep -A3 -i 'vga\\|display'"),
                    ),
                );
                if details_btn.clicked() {
                    toggle_details(ui, details_id, open);
                }

                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    let title = if healthy {
                        "Debian Native Mesa Active (Recommended)"
                    } else {
                        "AMD Graphics Configuration Conflict"
                    };
                    widgets::label(ui, title, Txt::Title, t.text);

                    let meta = format_runtime_meta(model);
                    if !meta.is_empty() {
                        widgets::label(ui, meta, Txt::Small, t.text_muted);
                    }

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        widgets::badge(ui, &drv_label, drv_tone, drv_icon);
                        widgets::badge(ui, mesa_label, mesa_tone, mesa_icon);
                        widgets::badge(ui, dmem_label, dmem_tone, dmem_icon);
                        widgets::badge(ui, kfd_label, kfd_tone, kfd_icon);
                    });
                });
            });
        });

        if open {
            show_details_body(ui, report, t);
        }
    });
}

fn format_runtime_meta(model: &AmdGraphicsViewModel) -> String {
    let mut parts = Vec::new();
    if let Some(mesa) = model.mesa_version.as_deref()
        && !mesa.trim().is_empty()
    {
        parts.push(format!("Mesa {mesa}"));
    }
    if let Some(kernel) = model.running_kernel.as_deref()
        && !kernel.trim().is_empty()
    {
        parts.push(format!("Kernel {kernel}"));
    }
    parts.join("  |  ")
}

fn show_details_body(ui: &mut Ui, report: &AmdHardwareReport, t: &Tokens) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = space::XS;

        if report.gpus.is_empty() {
            widgets::label(
                ui,
                "PCI display controllers: none detected",
                Txt::Mono,
                t.text_muted,
            );
        } else {
            widgets::label(ui, "Detected AMD PCI devices", Txt::Label, t.text);
            for gpu in &report.gpus {
                let drv = gpu.kernel_driver.as_deref().unwrap_or("unbound");
                widgets::label(
                    ui,
                    format!("{}  device {}  driver: {drv}", gpu.pci_slot, gpu.device_id),
                    Txt::Mono,
                    t.text_muted,
                );
            }
        }

        let icds = if report.opencl_icds.is_empty() {
            "OpenCL ICDs: none".to_owned()
        } else {
            format!("OpenCL ICDs: {}", report.opencl_icds.join(", "))
        };
        widgets::label(ui, icds, Txt::Mono, t.text_muted);

        let hsa = match report.hsa_override_gfx_version.as_deref() {
            Some(val) => format!("HSA_OVERRIDE_GFX_VERSION={val}"),
            None => "HSA_OVERRIDE_GFX_VERSION: unset".to_owned(),
        };
        widgets::label(ui, hsa, Txt::Mono, t.text_muted);

        if !report.compute_groups_missing.is_empty() {
            widgets::label(
                ui,
                format!(
                    "Missing compute groups for current user: {}",
                    report.compute_groups_missing.join(", ")
                ),
                Txt::Small,
                t.warning,
            );
        }

        if !report.rocm_pkgs_present.is_empty() {
            widgets::label(
                ui,
                format!(
                    "Installed Debian ROCm packages: {}",
                    report.rocm_pkgs_present.join(", ")
                ),
                Txt::Small,
                t.text_muted,
            );
        }

        for note in &report.notes {
            widgets::label(ui, note, Txt::Small, t.text_muted);
        }
    });
}

fn compute_recommendation_badge(
    recommendation: AmdComputeRecommendation,
) -> (&'static str, Tone, Option<Icon>) {
    match recommendation {
        AmdComputeRecommendation::PureDebianMesaGamingDefault => {
            ("Debian Mesa default", Tone::Ok, Some(Icon::Check))
        }
        AmdComputeRecommendation::RootlessPodmanDistrobox => (
            "Podman / Distrobox recommended",
            Tone::Ok,
            Some(Icon::Check),
        ),
        AmdComputeRecommendation::NativeDebianRocmOptIn => {
            ("Native Debian ROCm detected", Tone::Info, Some(Icon::Check))
        }
        AmdComputeRecommendation::ProhibitForeignRepoOrDkms => {
            ("Conflict active", Tone::Bad, Some(Icon::Bug))
        }
    }
}

fn show_compute_guidance_card(ui: &mut Ui, recommendation: AmdComputeRecommendation, t: &Tokens) {
    let guide_id = Id::unique("doctor-amd-rocm-guide");
    let open = details_open(ui, guide_id);
    let (badge_label, badge_tone, badge_icon) = compute_recommendation_badge(recommendation);
    let tile_tone = match recommendation {
        AmdComputeRecommendation::ProhibitForeignRepoOrDkms => Tone::Bad,
        AmdComputeRecommendation::NativeDebianRocmOptIn => Tone::Info,
        AmdComputeRecommendation::PureDebianMesaGamingDefault
        | AmdComputeRecommendation::RootlessPodmanDistrobox => Tone::Ok,
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Package, tile_tone, true, size::TILE);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                let guide_btn = widgets::expander(ui, "ROCm & OpenCL guide", open);
                help_card::attach(
                    &guide_btn,
                    &help_spec(
                        "Optional GPU compute (ROCm & OpenCL)",
                        "Opens Debian guidance for optional AI/ML and GPU compute workloads using Podman/Distrobox containers or native Debian ROCm packages.",
                        &["ROCm", "Optional"],
                        Some("Covers rocm-podman-support, Debian Sid ROCm packages (libamdhip64-6, rocm-opencl-icd, amd-smi), and HSA_OVERRIDE_GFX_VERSION."),
                        Some("rocminfo"),
                    ),
                );
                if guide_btn.clicked() {
                    toggle_details(ui, guide_id, open);
                }

                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, "Optional GPU compute (ROCm)", Txt::Title, t.text);
                    widgets::label(
                        ui,
                        "Desktop and gaming work best on Debian's built-in Mesa driver. ROCm is only needed for AI/ML or GPU compute.",
                        Txt::Body,
                        t.text_muted,
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        widgets::badge(ui, badge_label, badge_tone, badge_icon);
                    });
                });
            });
        });

        if open {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::SM;

                show_guidance_row(
                    ui,
                    Icon::Package,
                    Tone::Ok,
                    "Rootless Podman / Distrobox (rocm-podman-support, Recommended for AI/ML)",
                    "Runs full ROCm 6.4/7.x containers over in-tree amdgpu /dev/kfd with zero risk to Debian Mesa or active sid/testing library transitions.",
                    if recommendation == AmdComputeRecommendation::RootlessPodmanDistrobox {
                        Some(("Recommended", Tone::Ok))
                    } else {
                        None
                    },
                    t,
                );

                show_guidance_row(
                    ui,
                    Icon::Layers,
                    Tone::Info,
                    "Opt-in Native Debian ROCm (libamdhip64-6, rocm-opencl-icd, amd-smi)",
                    "Selective Debian ROCm Team packages for lightweight host compute such as Blender Cycles HIP, GGML/llama.cpp, and OpenCL tools.",
                    if recommendation == AmdComputeRecommendation::NativeDebianRocmOptIn {
                        Some(("Detected", Tone::Info))
                    } else {
                        None
                    },
                    t,
                );

                show_guidance_row(
                    ui,
                    Icon::Lock,
                    Tone::Bad,
                    "Blocked (repo.radeon.com / amdgpu-dkms)",
                    "Upstream Ubuntu LTS repositories and out-of-tree amdgpu-dkms fail against Debian testing/sid kernels and collide with native Debian Mesa.",
                    if recommendation == AmdComputeRecommendation::ProhibitForeignRepoOrDkms {
                        Some(("Conflict active", Tone::Bad))
                    } else {
                        Some(("Blocked", Tone::Neutral))
                    },
                    t,
                );

                widgets::label(
                    ui,
                    "Verify compute access with `rocminfo` (requires `video` and `render` group membership). Only set `HSA_OVERRIDE_GFX_VERSION` when a specific RDNA GPU needs an architecture override.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        }
    });
}

fn show_guidance_row(
    ui: &mut Ui,
    icon: Icon,
    tone: Tone,
    title: &str,
    summary: &str,
    badge: Option<(&str, Tone)>,
    t: &Tokens,
) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::tile(ui, icon, tone, false, size::TILE);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                widgets::label(ui, title, Txt::Label, t.text);
                if let Some((text, btone)) = badge {
                    widgets::badge(ui, text, btone, None);
                }
            });
            widgets::label(ui, summary, Txt::Small, t.text_muted);
        });
    });
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::amd::{AmdPciGpu, ROCM_INSTALL_OPEN};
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
    fn non_amd_host_renders_quiet_card_and_refresh_action() {
        const { assert!(ROCM_INSTALL_OPEN) };

        let model = AmdGraphicsViewModel::default();
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(AmdViewAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);

        let mut h = Harness::builder()
            .with_size([900.0, 600.0])
            .build_ui(move |ui| {
                let act = show_amd_graphics_view(ui, &model);
                if act != AmdViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label("No AMD graphics hardware detected")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_label_contains("Optional GPU compute (ROCm)")
                .is_none(),
            "non-AMD hosts must stay quiet without ROCm guidance clutter"
        );

        h.get_by_role_and_label(Role::Button, "Refresh").click();
        h.run();
        assert_eq!(*last_action.borrow(), AmdViewAction::Refresh);
    }

    #[test]
    fn healthy_rdna3_view_shows_native_mesa_badges_and_collapsed_details() {
        let model = AmdGraphicsViewModel {
            report: AmdHardwareReport {
                gpus: vec![AmdPciGpu {
                    pci_slot: "0000:03:00.0".to_owned(),
                    device_id: "0x744c".to_owned(),
                    kernel_driver: Some("amdgpu".to_owned()),
                }],
                kfd_present: true,
                firmware_installed: true,
                amdgpu_dkms_installed: false,
                foreign_amd_repos: Vec::new(),
                mesa_multiarch_coherent: Some(true),
                opencl_icds: Vec::new(),
                global_rocm_ld_so_conf: Vec::new(),
                dmem_cgroup_active: true,
                hsa_override_gfx_version: None,
                compute_groups_missing: Vec::new(),
                rocm_pkgs_present: Vec::new(),
                libamdhip64_5_broken: false,
                recommendation: AmdComputeRecommendation::PureDebianMesaGamingDefault,
                notes: Vec::new(),
            },
            mesa_version: Some("26.2.6-1".to_owned()),
            running_kernel: Some("7.3.5-amd64".to_owned()),
        };

        let mut h = Harness::builder()
            .with_size([920.0, 900.0])
            .build_ui(move |ui| {
                let act = show_amd_graphics_view(ui, &model);
                assert_eq!(act, AmdViewAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label("Debian Native Mesa Active (Recommended)")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "amdgpu").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Mesa :i386 coherent")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "dmem active")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "KFD ready")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Automated ROCm installation is currently closed")
                .is_none(),
            "developer lock banner must not appear"
        );
        assert!(
            h.query_by_label("Optional GPU compute (ROCm)").is_some(),
            "ROCm summary card must be shown"
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Debian Mesa default")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Rootless Podman / Distrobox")
                .is_none(),
            "technical ROCm guidance must stay collapsed by default"
        );
        assert!(
            h.query_by_label_contains("0000:03:00.0").is_none(),
            "collapsed Details must hide PCI slot lines by default"
        );

        h.get_by_role_and_label(Role::Button, "ROCm & OpenCL guide")
            .click();
        h.run();
        assert!(
            h.query_by_label_contains("Rootless Podman / Distrobox")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Opt-in Native Debian ROCm")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Blocked (repo.radeon.com / amdgpu-dkms)")
                .is_some()
        );
        assert!(h.query_by_label_contains("rocminfo").is_some());
    }

    #[test]
    fn conflict_view_warns_on_dkms_and_foreign_repo_and_toggles_details() {
        let model = AmdGraphicsViewModel {
            report: AmdHardwareReport {
                gpus: vec![AmdPciGpu {
                    pci_slot: "0000:03:00.0".to_owned(),
                    device_id: "0x744c".to_owned(),
                    kernel_driver: None,
                }],
                kfd_present: true,
                firmware_installed: false,
                amdgpu_dkms_installed: true,
                foreign_amd_repos: vec!["repo.radeon.com/amdgpu/6.4/ubuntu".to_owned()],
                mesa_multiarch_coherent: Some(false),
                opencl_icds: vec!["amdocl64.icd".to_owned()],
                global_rocm_ld_so_conf: Vec::new(),
                dmem_cgroup_active: false,
                hsa_override_gfx_version: Some("11.0.0".to_owned()),
                compute_groups_missing: vec!["video".to_owned(), "render".to_owned()],
                rocm_pkgs_present: vec!["libamdhip64-5".to_owned()],
                libamdhip64_5_broken: true,
                recommendation: AmdComputeRecommendation::ProhibitForeignRepoOrDkms,
                notes: vec!["Missing i386 Mesa packages: mesa-vulkan-drivers:i386".to_owned()],
            },
            mesa_version: None,
            running_kernel: Some("7.3.5-amd64".to_owned()),
        };

        let mut h = Harness::builder()
            .with_size([920.0, 1080.0])
            .build_ui(move |ui| {
                let _ = show_amd_graphics_view(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label("AMD graphics attention required")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Out-of-tree amdgpu-dkms or amdgpu-core")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("repo.radeon.com/amdgpu/6.4/ubuntu")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "unbound").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Mesa :i386 missing")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "dmem absent")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("HSA_OVERRIDE_GFX_VERSION=11.0.0")
                .is_none(),
            "Details must be collapsed initially"
        );

        h.get_by_role_and_label(Role::Button, "Details").click();
        h.run();

        assert!(h.query_by_label_contains("0000:03:00.0").is_some());
        assert!(h.query_by_label_contains("amdocl64.icd").is_some());
        assert!(
            h.query_by_label_contains("HSA_OVERRIDE_GFX_VERSION=11.0.0")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Missing compute groups for current user: video, render")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("Missing i386 Mesa packages: mesa-vulkan-drivers:i386")
                .is_some()
        );
    }
}
