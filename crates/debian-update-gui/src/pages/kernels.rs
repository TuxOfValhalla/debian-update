//! Read-only Kernels & Secure Boot page (`mockups/kernels.html`).
//!
//! Displays the running kernel (marked `Protected` and never removable), CPU ISA tier badge
//! (`znver4`/`v4`/`v3`/`baseline`), kernel track and retention summary, installed kernels,
//! `/boot` space headroom, NVIDIA kernel/package coherence, and passive Secure Boot / 3-step MOK
//! readiness state behind collapsed `Details` expanders when healthy. All interactive controls
//! return intent values and never execute shell commands. Every colour comes from [`theme::Tokens`].

use std::collections::BTreeMap;

use debian_update_core::bootverify::{TriadReport, TriadVerdict};
use debian_update_core::cachyos::{self, CpuLevel, KernelKind, RetentionPlan};
use debian_update_core::distro::DistroProfile;
use debian_update_core::eac;
use debian_update_core::kernel::KernelRelease;
use debian_update_core::secureboot::{CachyOsLockdownRisk, KeyPair, MokState, SecureBoot};
use debian_update_core::shield::{
    self, CachyosKernelStageAndApply, EacNonSystemdAdapterWrite, EacSystemdSetupWrite,
    ShieldVerdict,
};
use eframe::egui::{Align, Layout, Rect, Sense, Stroke, Ui, vec2};

use super::bootloader::EacBootloaderStatus;
use super::{body, bytes, head};
use crate::actions::{CachyOsMirrorStatus, CachyOsTrack};
use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::paint::corner;
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Threshold below which `/boot` free space triggers a warning notice (250 MB).
pub const BOOT_LOW_BYTES: u64 = 250 * 1000 * 1000;

/// Sub-tab inside the Kernels page.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KernelsTab {
    /// Daily kernels, CachyOS flavors, retention, `/boot` space, NVIDIA coherence, and Secure Boot/MOK.
    #[default]
    Kernels,
    /// Dedicated Easy Anti-Cheat Linux v2 (CachyOS alongside GRUB) setup and one-time BootNext view.
    Eac,
}

/// Interactive CachyOS kernel track & live mirror state for [`show_kernels_page_with_cachyos`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelCachyOsState {
    /// Active sub-tab on the Kernels page (`Kernels` or `Anti-Cheat (EAC)`).
    pub active_tab: KernelsTab,
    /// Currently selected CachyOS kernel track.
    pub selected_track: CachyOsTrack,
    /// Last live passive mirror probe result for the selected track, when checked.
    pub mirror_status: Option<CachyOsMirrorStatus>,
    /// Last passive mirror probe error, if any.
    pub mirror_error: Option<String>,
    /// True while a live mirror check is running in the background.
    pub checking_mirror: bool,
    /// True while parallel mirror ranking is running in the background.
    pub ranking_mirrors: bool,
    /// Subtle summary of the active CachyOS mirror and latency (e.g. `Active: no.mirror.cx (82 ms, 12 fresh)`).
    pub active_mirror_summary: Option<String>,
}

/// Intent returned by [`show_kernels_page`] and [`show_kernels_page_with_cachyos`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelPageAction {
    /// No action triggered this frame.
    None,
    /// User selected an installed kernel release to inspect.
    SelectKernel(String),
    /// User requested a fresh read-only probe of kernel and Secure Boot state.
    Refresh,
    /// User selected a CachyOS kernel flavor/track.
    SelectCachyOsTrack(CachyOsTrack),
    /// User requested a live passive CachyOS `.db` mirror availability check.
    CheckCachyOsMirror(CachyOsTrack),
    /// User requested parallel freshness-checked ranking of CachyOS and Arch `multilib` mirrors.
    RankMirrors,
    /// User requested 1-click CachyOS kernel install or update via the privileged helper.
    InstallOrUpdateCachyOs {
        track: CachyOsTrack,
        version: Option<String>,
    },
    /// User requested starting the 3-step Secure Boot MOK enrollment flow.
    EnrollMok,
    /// User requested cleanly removing an older non-running kernel via `kernel-remove`.
    RemoveKernel(String),
    /// User requested staging the isolated CachyOS EAC Linux v2 boot entry alongside GRUB.
    EacSetupGrub,
    /// User requested one-time UEFI `BootNext` reboot into CachyOS EAC Linux v2 mode.
    EacBootNextReboot,
    /// User requested removing isolated CachyOS EAC ESP files, hook, and UEFI entry.
    EacRollback,
}

/// Passive Secure Boot and MOK status snapshot for [`KernelPageModel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureBootStatus {
    /// Firmware Secure Boot state from passive efivar inspection.
    pub secure_boot: SecureBoot,
    /// MOK enrollment state for the discovered signing key, if applicable.
    pub mok_state: MokState,
    /// Discovered MOK keypair paths, when present on disk.
    pub keypair: Option<KeyPair>,
}

/// Read-only model rendered by [`show_kernels_page`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelPageModel {
    /// Currently running kernel release (`/proc/sys/kernel/osrelease`).
    pub running: Option<KernelRelease>,
    /// Installed kernel releases discovered in `/boot`.
    pub installed: Vec<KernelRelease>,
    /// Free bytes on `/boot`, when known.
    pub boot_free_bytes: Option<u64>,
    /// Total bytes on `/boot`, when known.
    pub boot_total_bytes: Option<u64>,
    /// Version of the loaded `nvidia` kernel module, when present.
    pub nvidia_loaded: Option<String>,
    /// Version of the installed `nvidia` driver on disk, when present.
    pub nvidia_installed: Option<String>,
    /// Passive Secure Boot and MOK status, when probed.
    pub secureboot: Option<SecureBootStatus>,
    /// Paths or names of unsigned out-of-tree DKMS kernel modules.
    pub unsigned_dkms: Vec<String>,
    /// Detected x86-64 CPU ISA tier from `/proc/cpuinfo` (`znver4`/`v4`/`v3`/`baseline`).
    pub cpu_level: Option<CpuLevel>,
    /// Passive `BootVerify` triad verification reports keyed by kernel release string.
    pub boot_triads: BTreeMap<String, TriadReport>,
    /// Kernel retention plan (kept kernels and older purge candidates), when computed.
    pub retention: Option<RetentionPlan>,
    /// Passive GRUB lockdown / `module.sig_enforce` risk check for CachyOS + DKMS systems.
    pub lockdown_risk: Option<CachyOsLockdownRisk>,
    /// Passive Easy Anti-Cheat Linux v2 (CachyOS alongside GRUB) readiness snapshot.
    pub eac: Option<EacBootloaderStatus>,
    /// True when RustGuard detects a supported gaming handheld for `linux-cachyos-deckify`.
    pub deckify_supported: bool,
}

/// Renders the read-only Kernels & Secure Boot page.
pub fn show_kernels_page(ui: &mut Ui, model: &KernelPageModel) -> KernelPageAction {
    let mut state = KernelCachyOsState::default();
    show_kernels_page_with_cachyos(ui, model, &mut state)
}

/// Renders the Kernels & Secure Boot page with interactive CachyOS track selection, live mirror
/// availability readout, 1-click install/update intent, and 3-step MOK enrollment intent.
pub fn show_kernels_page_with_cachyos(
    ui: &mut Ui,
    model: &KernelPageModel,
    cachyos_state: &mut KernelCachyOsState,
) -> KernelPageAction {
    show_kernels_page_with_profile(ui, model, cachyos_state, None)
}

/// Renders the Kernels & Secure Boot page with [`DistroProfile`] RustGuard gating.
pub fn show_kernels_page_with_profile(
    ui: &mut Ui,
    model: &KernelPageModel,
    cachyos_state: &mut KernelCachyOsState,
    profile: Option<&DistroProfile>,
) -> KernelPageAction {
    use debian_update_i18n::Key;
    let i18n = crate::i18n_of(ui);
    let t = theme::tokens_of(ui);
    let mut action = KernelPageAction::None;

    head(
        ui,
        i18n.get(Key::GUI_KRN_TITLE),
        Some(i18n.get(Key::GUI_KRN_SUB)),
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
                    title: "Refresh kernel probe".to_owned(),
                    plain_summary: "Re-reads installed kernels, /boot free space, CPU ISA level, Secure Boot MOK state, and EAC readiness.".to_owned(),
                    badges: vec![i18n.get(Key::GUI_COMMON_READ_ONLY).to_owned()],
                    tech_detail: None,
                    related_command: Some("uname -r".to_owned()),
                },
            );
            if refresh.clicked() {
                action = KernelPageAction::Refresh;
            }
        },
    );

    // Calm sub-tabs: Kernels | Anti-Cheat (EAC)
    let tab_rect = ui
        .horizontal(|ui| {
            ui.add_space(size::PAGE_PAD_X);
            ui.spacing_mut().item_spacing.x = space::SM;
            for (tab, label) in [
                (KernelsTab::Kernels, i18n.get(Key::GUI_KRN_TITLE)),
                (KernelsTab::Eac, i18n.get(Key::GUI_KRN_TAB_EAC)),
            ] {
                let r = widgets::tab(ui, label, None, cachyos_state.active_tab == tab);
                let distro_label = profile
                    .map(|p| p.kind.display_name())
                    .unwrap_or("distribution");
                let tab_help = match tab {
                    KernelsTab::Kernels => HelpCardSpec {
                        title: "Kernels overview".to_owned(),
                        plain_summary: format!("Manage {distro_label} and CachyOS kernels, mirror checks, retention cleanup, and Secure Boot MOK status."),
                        badges: vec!["Kernels".to_owned()],
                        tech_detail: None,
                        related_command: None,
                    },
                    KernelsTab::Eac => HelpCardSpec {
                        title: "Anti-Cheat (EAC) mode".to_owned(),
                        plain_summary: "Stage and boot a dedicated Easy Anti-Cheat compatible CachyOS kernel via one-time UEFI BootNext.".to_owned(),
                        badges: vec!["EAC".to_owned(), "Gaming".to_owned()],
                        tech_detail: Some("Your default daily kernel and bootloader remain untouched.".to_owned()),
                        related_command: Some("efibootmgr".to_owned()),
                    },
                };
                help_card::attach(&r, &tab_help);
                if r.clicked() && cachyos_state.active_tab != tab {
                    cachyos_state.active_tab = tab;
                    ui.ctx().request_repaint();
                }
            }
        })
        .response
        .rect;
    let full = ui.max_rect();
    ui.painter()
        .hline(full.x_range(), tab_rect.bottom(), Stroke::new(t.line, t.border));
    ui.add_space(18.0);

    match cachyos_state.active_tab {
        KernelsTab::Kernels => {
            body(ui, "kernels-page", |ui| {
                show_platform_and_retention(ui, model, profile, &t);

                if let Some(a) = show_cachyos_track_card(ui, model, cachyos_state, profile, &t) {
                    action = a;
                }

                if let Some(kernel_action) = show_installed_kernels(ui, model, &t) {
                    action = kernel_action;
                }

                show_boot_space(ui, model, &t);
                show_nvidia_coherence(ui, model, &t);
                if show_secure_boot(ui, model, &t) {
                    action = KernelPageAction::EnrollMok;
                }
            });
        }
        KernelsTab::Eac => {
            body(ui, "kernels-eac-page", |ui| {
                if let Some(eac_action) = show_eac_kernel_tab(ui, model, cachyos_state, profile, &t)
                {
                    action = eac_action;
                }
            });
        }
    }

    action
}

fn shield_verdict_block_info(verdict: &ShieldVerdict) -> Option<(&str, Option<&str>)> {
    match verdict {
        ShieldVerdict::HardBlock {
            reason,
            recommended_alternative,
            ..
        } => Some((reason.as_str(), *recommended_alternative)),
        ShieldVerdict::Hide { reason } => Some((reason.as_str(), None)),
        _ => None,
    }
}

fn show_eac_kernel_tab(
    ui: &mut Ui,
    model: &KernelPageModel,
    state: &mut KernelCachyOsState,
    profile: Option<&DistroProfile>,
    t: &Tokens,
) -> Option<KernelPageAction> {
    let mut action = None;
    let eac = model.eac.as_ref();
    let is_non_debian = profile.is_some_and(|p| !p.kind.is_pure_debian());
    let grub_label = if is_non_debian {
        "system GRUB"
    } else {
        "Debian GRUB"
    };
    let eac_verdict = profile.map(|p| {
        if p.init.is_systemd() {
            shield::evaluate_shield::<EacSystemdSetupWrite>(p)
        } else {
            shield::evaluate_shield::<EacNonSystemdAdapterWrite>(p)
        }
    });
    let eac_blocked = eac_verdict.as_ref().and_then(shield_verdict_block_info);

    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_KRN_EAC_CAP),
        false,
    );

    let (badge_label, badge_tone) = match eac {
        Some(status) => status.effective_badge(),
        None => ("Not probed yet", Tone::Neutral),
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;
            widgets::tile(ui, Icon::Shield, Tone::Neutral, false, size::TILE);
            widgets::label_line(ui, "CachyOS EAC Linux v2", Txt::Title, t.text);
            widgets::badge(ui, badge_label, badge_tone, None);
            if let Some(level) = model.cpu_level {
                let (tier_label, tier_tone) = cpu_level_badge(level);
                widgets::badge(ui, &format!("CPU tier: {tier_label}"), tier_tone, None);
            }
        });

        let summary = match eac.and_then(|e| e.eac_kernel_installed.as_deref()) {
            Some(rel) if eac.is_some_and(|e| e.eac_boot_entry_staged) => format!(
                "CachyOS EAC kernel {rel} is installed and staged in /boot/efi/EFI/cachyos-eac. Your daily {grub_label} remains default; use one-time BootNext to enter EAC mode."
            ),
            Some(rel) => format!(
                "CachyOS EAC kernel {rel} is installed, but the isolated systemd-boot ESP entry is not staged yet. Run 'Set up EAC boot entry' to finish."
            ),
            None => format!(
                "Installs linux-cachyos-eac with matching CachyOS prebuilt NVIDIA modules (zero local DKMS, never MOK-signed) alongside your untouched {grub_label} boot menu."
            ),
        };
        widgets::label(ui, summary, Txt::Body, t.text_muted);

        if let Some((reason, alt)) = eac_blocked {
            widgets::notice(ui, Tone::Info, Icon::Shield, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, "EAC Linux v2 unavailable on this distribution", Txt::Label, t.text);
                widgets::label(ui, reason, Txt::Small, t.text_muted);
                if let Some(alt_text) = alt {
                    widgets::label(ui, alt_text, Txt::Small, t.text_muted);
                }
            });
        } else if let Some(ShieldVerdict::WarnGate { reason, .. }) = eac_verdict.as_ref() {
            widgets::label(ui, reason, Txt::Small, t.text_muted);
        }

        if let Some(eac_status) = eac {
            let checks = [
                ("UEFI Secure Boot", eac_status.secure_boot_enabled),
                ("TPM 2.0", eac_status.tpm2_present),
                ("IOMMU enforcing", eac_status.iommu_enforcing),
                ("CachyOS CA in UEFI db", eac_status.cert_enrolled_uefi_db),
            ];
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::SM;
                for (name, ok) in checks {
                    let lbl = format!("{name}: {}", if ok { "yes" } else { "no" });
                    widgets::badge(
                        ui,
                        &lbl,
                        if ok { Tone::Ok } else { Tone::Neutral },
                        if ok { Some(Icon::Check) } else { None },
                    );
                }
            });

            if eac_status.recovery_key_risk {
                widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
                    widgets::label(
                        ui,
                        "LUKS TPM PCR binding or Windows BitLocker detected - keep your recovery keys handy before enrolling UEFI db keys.",
                        Txt::Small,
                        t.text,
                    );
                });
            }

            if !eac_status.findings.is_empty() {
                for finding in &eac_status.findings {
                    widgets::label(ui, format!("- {finding}"), Txt::Small, t.text_muted);
                }
            }
        }

        // Mirror readout when user checked CachyOsTrack::Eac.
        if state.checking_mirror && state.selected_track == CachyOsTrack::Eac {
            widgets::label(
                ui,
                "Checking CachyOS mirrors for linux-cachyos-eac...",
                Txt::Small,
                t.text_muted,
            );
        } else if let Some(status) = state
            .mirror_status
            .as_ref()
            .filter(|s| s.track == CachyOsTrack::Eac)
        {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label_line(
                    ui,
                    format!("Upstream {}: {}", status.package_name, status.version),
                    Txt::Body,
                    t.text,
                );
                widgets::badge(ui, &status.winning_repo, Tone::Accent, Some(Icon::Check));
            });
            if status.fallback_used {
                widgets::label(ui, &status.selection_reason, Txt::Small, t.text_muted);
            }
        } else if let Some(err) = state
            .mirror_error
            .as_ref()
            .filter(|_| state.selected_track == CachyOsTrack::Eac)
        {
            widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
                widgets::label(ui, err, Txt::Small, t.text);
            });
        }

        let eac_installed_and_staged = eac.is_some_and(EacBootloaderStatus::is_installed_and_staged);
        let eac_cert_enrolled = eac.is_some_and(|e| e.cert_enrolled_uefi_db);

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;

            ui.add_enabled_ui(!state.checking_mirror, |ui| {
                if widgets::button(
                    ui,
                    "Check EAC mirror",
                    Some(Icon::Globe),
                    Kind::Normal,
                    Size::Small,
                )
                .clicked()
                {
                    state.selected_track = CachyOsTrack::Eac;
                    action = Some(KernelPageAction::CheckCachyOsMirror(CachyOsTrack::Eac));
                }
            });

            let can_setup_eac = eac_blocked.is_none();
            let can_boot_eac = can_setup_eac && eac_installed_and_staged && eac_cert_enrolled;
            let setup_kind = if can_setup_eac && !can_boot_eac {
                Kind::Primary
            } else {
                Kind::Normal
            };
            let setup_label = if eac_installed_and_staged {
                "Update CachyOS EAC mode"
            } else {
                "Set up CachyOS EAC mode"
            };
            let setup_resp = ui
                .add_enabled_ui(can_setup_eac, |ui| {
                    widgets::button(
                        ui,
                        setup_label,
                        Some(Icon::Kernel),
                        setup_kind,
                        Size::Small,
                    )
                })
                .inner;
            let setup_resp = if let Some((reason, _)) = eac_blocked {
                setup_resp.on_disabled_hover_text(reason)
            } else {
                setup_resp
            };
            if setup_resp.clicked() {
                state.selected_track = CachyOsTrack::Eac;
                action = Some(KernelPageAction::EacSetupGrub);
            }

            let boot_kind = if can_boot_eac {
                Kind::Primary
            } else {
                Kind::Normal
            };
            ui.add_enabled_ui(can_boot_eac, |ui| {
                let btn = widgets::button(
                    ui,
                    "Reboot into EAC mode (once)",
                    Some(Icon::Restart),
                    boot_kind,
                    Size::Small,
                );
                let btn = if let Some((reason, _)) = eac_blocked {
                    btn.on_disabled_hover_text(reason)
                } else {
                    btn
                };
                if btn.clicked() {
                    action = Some(KernelPageAction::EacBootNextReboot);
                }
            });

            let eac_removable =
                eac.is_some_and(|e| e.eac_boot_entry_staged || e.eac_kernel_installed.is_some());
            let running_eac = model
                .running
                .as_ref()
                .is_some_and(|k| eac::is_eac_kernel_release(&k.release));
            if eac_removable {
                ui.add_enabled_ui(!running_eac, |ui| {
                    let btn = widgets::button(
                        ui,
                        "Remove EAC mode",
                        Some(Icon::Shield),
                        Kind::Ghost,
                        Size::Small,
                    )
                    .on_disabled_hover_text("Reboot into a normal kernel before removing EAC mode");
                    if btn.clicked() {
                        action = Some(KernelPageAction::EacRollback);
                    }
                });
            }
        });
    });

    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_KRN_EAC_SAFE_CAP),
        true,
    );
    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;
        widgets::label(
            ui,
            "- Zero MOK or local sbctl signatures are ever added to linux-cachyos-eac or its isolated systemd-boot loader.",
            Txt::Small,
            t.text_muted,
        );
        widgets::label(
            ui,
            "- Existing UEFI Platform Key (PK) and Windows / other OS keys are preserved; only the CachyOS EAC CA is appended to UEFI db.",
            Txt::Small,
            t.text_muted,
        );
        widgets::label(
            ui,
            format!(
                "- Daily boots always stay on {grub_label}. Reboot into EAC uses UEFI BootNext for a single session only."
            ),
            Txt::Small,
            t.text_muted,
        );
    });

    action
}

fn show_cachyos_track_card(
    ui: &mut Ui,
    model: &KernelPageModel,
    state: &mut KernelCachyOsState,
    profile: Option<&DistroProfile>,
    t: &Tokens,
) -> Option<KernelPageAction> {
    let mut action = None;
    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_KRN_FLAVORS_CAP),
        false,
    );
    let cachyos_verdict = profile.map(shield::evaluate_shield::<CachyosKernelStageAndApply>);
    let cachyos_blocked = cachyos_verdict.as_ref().and_then(shield_verdict_block_info);

    let deckify_visible = is_deckify_visible(model);
    // Keep the daily flavor selector focused on non-EAC flavors (EAC has its own tab) and
    // hide Deckify unless RustGuard detects a supported handheld or Deckify is already installed.
    if state.selected_track == CachyOsTrack::Eac
        || (state.selected_track == CachyOsTrack::Deckify && !deckify_visible)
    {
        state.selected_track = CachyOsTrack::Standard;
    }

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            for track in CachyOsTrack::ALL {
                if track == CachyOsTrack::Deckify && !deckify_visible {
                    continue;
                }
                if widgets::tab(ui, track.label(), None, state.selected_track == track).clicked()
                    && state.selected_track != track
                {
                    state.selected_track = track;
                    state.mirror_status = None;
                    state.mirror_error = None;
                    action = Some(KernelPageAction::SelectCachyOsTrack(track));
                }
            }
            if let Some(level) = model.cpu_level {
                let (tier_label, tier_tone) = cpu_level_badge(level);
                let tier_text = format!("CPU tier: {tier_label}");
                widgets::badge(ui, &tier_text, tier_tone, None);
            }
        });

        widgets::label(
            ui,
            format!(
                "{} ({}) - {}",
                state.selected_track.label(),
                state.selected_track.package_name(),
                state.selected_track.summary()
            ),
            Txt::Small,
            t.text_muted,
        );

        if state.checking_mirror {
            widgets::label(
                ui,
                format!(
                    "Checking CachyOS mirrors for {}...",
                    state.selected_track.package_name()
                ),
                Txt::Small,
                t.text_muted,
            );
        } else if let Some(status) = state
            .mirror_status
            .as_ref()
            .filter(|s| s.track == state.selected_track)
        {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label_line(
                    ui,
                    format!("Upstream {}: {}", status.package_name, status.version),
                    Txt::Body,
                    t.text,
                );
                widgets::badge(ui, &status.winning_repo, Tone::Accent, Some(Icon::Check));
                if status.fallback_used {
                    widgets::badge(ui, "Newer fallback tier", Tone::Info, None);
                }
            });
            if status.fallback_used {
                widgets::label(ui, &status.selection_reason, Txt::Small, t.text_muted);
            }
        } else if let Some(err) = &state.mirror_error {
            widgets::notice(ui, Tone::Warn, Icon::Info, |ui| {
                widgets::label(ui, err, Txt::Small, t.text);
            });
        } else {
            widgets::label(
                ui,
                "Check mirror to query the newest signed version across your compatible CPU tiers (automatically falls back from znver4 to v4 when v4 is newer).",
                Txt::Small,
                t.text_muted,
            );
        }

        if let Some((reason, alt)) = cachyos_blocked {
            widgets::notice(ui, Tone::Info, Icon::Shield, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(
                    ui,
                    "CachyOS kernels blocked by RustGuard",
                    Txt::Label,
                    t.text,
                );
                widgets::label(ui, reason, Txt::Small, t.text_muted);
                if let Some(alt_text) = alt {
                    widgets::label(ui, alt_text, Txt::Small, t.text_muted);
                }
            });
        } else if let Some(ShieldVerdict::WarnGate { reason, .. }) = cachyos_verdict.as_ref() {
            widgets::label(ui, reason, Txt::Small, t.text_muted);
        } else if let Some(ShieldVerdict::AllowWithNote { note, .. }) = cachyos_verdict.as_ref() {
            widgets::label(ui, note, Txt::Small, t.text_muted);
        }

        if let Some(summary) = &state.active_mirror_summary {
            widgets::label(ui, summary, Txt::Small, t.text_muted);
        }

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;
            let check_label = if state.checking_mirror {
                "Checking mirror..."
            } else {
                "Check CachyOS mirror"
            };
            ui.add_enabled_ui(!state.checking_mirror, |ui| {
                let btn = widgets::button(
                    ui,
                    check_label,
                    Some(Icon::Globe),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &HelpCardSpec {
                        title: "Check CachyOS mirror".to_owned(),
                        plain_summary: "Queries curated HTTPS CachyOS mirrors for the latest kernel version matching your CPU ISA tier without installing anything.".to_owned(),
                        badges: vec!["HTTPS".to_owned(), "Read-only".to_owned()],
                        tech_detail: Some(format!("Selected track: {}", state.selected_track.label())),
                        related_command: None,
                    },
                );
                if btn.clicked() {
                    action = Some(KernelPageAction::CheckCachyOsMirror(state.selected_track));
                }
            });

            let rank_label = if state.ranking_mirrors {
                "Ranking..."
            } else {
                "Rank mirrors"
            };
            ui.add_enabled_ui(!state.ranking_mirrors, |ui| {
                let btn = widgets::button(
                    ui,
                    rank_label,
                    Some(Icon::Globe),
                    Kind::Ghost,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &HelpCardSpec {
                        title: "Rank CachyOS mirrors".to_owned(),
                        plain_summary: "Benchmarks allowlisted HTTPS mirrors in parallel, filters stale mirrors (>24h old), and saves the fastest order.".to_owned(),
                        badges: vec!["Mirrors".to_owned(), "HTTPS".to_owned()],
                        tech_detail: Some("Saved to config.json under cachyos_mirrors.".to_owned()),
                        related_command: None,
                    },
                );
                if btn.clicked() {
                    action = Some(KernelPageAction::RankMirrors);
                }
            });

            let install_label = format!(
                "Install / update CachyOS ({})",
                state.selected_track.label()
            );
            let install_enabled = cachyos_blocked.is_none();
            let install_btn = ui
                .add_enabled_ui(install_enabled, |ui| {
                    widgets::button(
                        ui,
                        &install_label,
                        Some(Icon::Kernel),
                        if install_enabled {
                            Kind::Primary
                        } else {
                            Kind::Ghost
                        },
                        Size::Small,
                    )
                })
                .inner;
            let install_btn = if let Some((reason, _)) = cachyos_blocked {
                install_btn.on_disabled_hover_text(reason)
            } else {
                install_btn
            };
            help_card::attach(
                &install_btn,
                &HelpCardSpec {
                    title: format!("Install CachyOS ({})", state.selected_track.label()),
                    plain_summary: "Stages verified CachyOS kernel packages without root, builds a hostonly initramfs, and installs atomically without removing your running kernel.".to_owned(),
                    badges: vec!["CachyOS".to_owned(), "RustGuard".to_owned()],
                    tech_detail: Some(
                        if profile.is_some_and(|p| p.kind.is_ubuntu_family()) {
                            "CachyOS NVIDIA Master will be enforced on NVIDIA GPUs."
                        } else {
                            "Includes matching prebuilt NVIDIA modules when an NVIDIA GPU is present."
                        }
                        .to_owned(),
                    ),
                    related_command: None,
                },
            );
            if install_btn.clicked() {
                action = Some(KernelPageAction::InstallOrUpdateCachyOs {
                    track: state.selected_track,
                    version: state.mirror_status.as_ref().map(|s| s.version.clone()),
                });
            }
        });
    });

    action
}

fn expander_open(ui: &mut Ui, key: &str, default_open: bool) -> bool {
    let id = ui.scope_id().with(("kernels-details-expander", key));
    let open = ui
        .ctx()
        .data_mut(|d| d.get_temp::<bool>(id).unwrap_or(default_open));
    let exp = widgets::expander(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_COMMON_DETAILS),
        open,
    );
    help_card::attach(
        &exp,
        &HelpCardSpec {
            title: "Technical kernel details".to_owned(),
            plain_summary: "Expands or collapses detailed diagnostics for this kernel section.".to_owned(),
            badges: vec!["Details".to_owned(), "Read-only".to_owned()],
            tech_detail: None,
            related_command: None,
        },
    );
    if exp.clicked() {
        let next = !open;
        ui.ctx().data_mut(|d| d.insert_temp(id, next));
        ui.ctx().request_repaint();
        return next;
    }
    open
}

fn is_deckify_installed(model: &KernelPageModel) -> bool {
    model.installed.iter().chain(model.running.iter()).any(|k| {
        matches!(
            cachyos::classify_kernel(k),
            KernelKind::CachyOs(ref flavor) if flavor == "cachyos-deckify"
        )
    })
}

fn is_deckify_visible(model: &KernelPageModel) -> bool {
    model.deckify_supported || is_deckify_installed(model)
}

fn cpu_level_badge(level: CpuLevel) -> (&'static str, Tone) {
    match level {
        CpuLevel::Znver4 => ("znver4", Tone::Accent),
        CpuLevel::V4 => ("v4", Tone::Accent),
        CpuLevel::V3 => ("v3", Tone::Info),
        CpuLevel::Baseline => ("baseline", Tone::Neutral),
    }
}

fn distro_short_name(profile: Option<&DistroProfile>) -> &'static str {
    profile.map(|p| p.kind.display_name()).unwrap_or("Debian")
}

fn track_label(
    running: Option<&KernelRelease>,
    installed: &[KernelRelease],
    profile: Option<&DistroProfile>,
) -> String {
    let primary = running.or_else(|| installed.last());
    match primary.map(cachyos::classify_kernel) {
        Some(KernelKind::DebianStock) => format!("{} stock", distro_short_name(profile)),
        Some(KernelKind::CachyOs(flavor)) => format!("CachyOS ({flavor})"),
        Some(KernelKind::Other(flavor)) if !flavor.is_empty() => format!("Custom ({flavor})"),
        Some(KernelKind::Other(_)) => "Custom kernel".to_owned(),
        None => "No active kernel".to_owned(),
    }
}

fn show_platform_and_retention(
    ui: &mut Ui,
    model: &KernelPageModel,
    profile: Option<&DistroProfile>,
    t: &Tokens,
) {
    let incomplete_triads: Vec<&TriadReport> = model
        .boot_triads
        .values()
        .filter(|r| matches!(r.verdict, TriadVerdict::Incomplete { .. }))
        .collect();
    let lockdown_at_risk = model
        .lockdown_risk
        .as_ref()
        .is_some_and(|risk| risk.at_risk);

    if model.cpu_level.is_none()
        && model.retention.is_none()
        && model.boot_triads.is_empty()
        && !lockdown_at_risk
    {
        return;
    }

    let has_warning = !incomplete_triads.is_empty() || lockdown_at_risk;
    let track = track_label(model.running.as_ref(), &model.installed, profile);
    let retention_summary = match &model.retention {
        Some(plan) if plan.purge_candidates.is_empty() => {
            format!("{} kept", plan.keep.len())
        }
        Some(plan) => {
            format!(
                "{} kept, {} older eligible for cleanup",
                plan.keep.len(),
                plan.purge_candidates.len()
            )
        }
        None => format!("{} installed", model.installed.len()),
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        let mut details_open = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            let tile_tone = if has_warning {
                Tone::Warn
            } else {
                Tone::Neutral
            };
            widgets::tile(ui, Icon::Kernel, tile_tone, false, size::TILE);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                details_open = expander_open(ui, "platform-retention", false);

                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(ui, &track, Txt::Title, t.text);
                    if let Some(level) = model.cpu_level {
                        let (badge_text, badge_tone) = cpu_level_badge(level);
                        widgets::badge(ui, badge_text, badge_tone, None);
                    }
                    if !incomplete_triads.is_empty() {
                        widgets::badge(ui, "Boot triad incomplete", Tone::Warn, None);
                    }
                    if lockdown_at_risk {
                        widgets::badge(ui, "Lockdown conflict", Tone::Warn, None);
                    }
                });
            });
        });

        let has_cachyos = model
            .installed
            .iter()
            .chain(model.running.iter())
            .any(|k| matches!(cachyos::classify_kernel(k), KernelKind::CachyOs(_)));
        let is_non_debian = profile.is_some_and(|p| !p.kind.is_pure_debian());
        let policy_note = if has_cachyos {
            if is_non_debian {
                "Policy: keep 2 newest CachyOS kernels + 1 system fallback."
            } else {
                "Policy: keep 2 newest CachyOS kernels + 1 Debian fallback."
            }
        } else if is_non_debian {
            "Policy: keep 2 newest system kernels."
        } else {
            "Policy: keep 2 newest Debian kernels."
        };
        widgets::label(
            ui,
            format!("Retention: {retention_summary}. {policy_note}"),
            Txt::Small,
            t.text_muted,
        );

        if !incomplete_triads.is_empty() {
            widgets::notice(ui, Tone::Warn, Icon::Kernel, |ui| {
                widgets::label(
                    ui,
                    format!(
                        "{} kernel(s) have incomplete boot assets:",
                        incomplete_triads.len()
                    ),
                    Txt::Label,
                    t.text,
                );
                for report in &incomplete_triads {
                    if let TriadVerdict::Incomplete { defects } = &report.verdict {
                        widgets::label(
                            ui,
                            format!("{}: {}", report.release, defects.join("; ")),
                            Txt::Small,
                            t.text_muted,
                        );
                    }
                }
            });
        }

        if let Some(risk) = &model.lockdown_risk
            && let Some(warning) = &risk.warning
        {
            widgets::notice(ui, Tone::Warn, Icon::Shield, |ui| {
                widgets::label(
                    ui,
                    "GRUB lockdown parameters conflict with CachyOS DKMS",
                    Txt::Label,
                    t.text,
                );
                widgets::label(ui, warning, Txt::Small, t.text_muted);
            });
        }

        if details_open {
            if let Some(level) = model.cpu_level {
                widgets::label(
                    ui,
                    format!(
                        "CPU ISA repository priority: {}",
                        level.repo_priority().join(" -> ")
                    ),
                    Txt::Mono,
                    t.text_muted,
                );
            }
            if let Some(plan) = &model.retention {
                for dec in &plan.keep {
                    widgets::label(
                        ui,
                        format!("Keep {}: {}", dec.release.release, dec.reason),
                        Txt::Small,
                        t.text_muted,
                    );
                }
                for dec in &plan.purge_candidates {
                    widgets::label(
                        ui,
                        format!("Cleanup candidate {}: {}", dec.release.release, dec.reason),
                        Txt::Small,
                        t.text_muted,
                    );
                }
            }
            if !model.boot_triads.is_empty() {
                let ready_count = model
                    .boot_triads
                    .values()
                    .filter(|r| r.verdict == TriadVerdict::BootReady)
                    .count();
                widgets::label(
                    ui,
                    format!(
                        "Boot verification: {ready_count} of {} kernel(s) verified boot-ready.",
                        model.boot_triads.len()
                    ),
                    Txt::Small,
                    t.text_muted,
                );
            }
        }
    });
}

fn show_installed_kernels(
    ui: &mut Ui,
    model: &KernelPageModel,
    t: &Tokens,
) -> Option<KernelPageAction> {
    let mut selected = None;
    let running_release = model.running.as_ref().map(|r| r.release.as_str());

    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_KRN_INSTALLED_CAP),
        true,
    );

    let mut rows: Vec<&KernelRelease> = Vec::new();
    if let Some(r) = &model.running
        && !model.installed.iter().any(|k| k.release == r.release)
    {
        rows.push(r);
    }
    // Show newest first so the active/newest kernels appear at the top.
    for k in model.installed.iter().rev() {
        rows.push(k);
    }

    if rows.is_empty() {
        widgets::notice(ui, Tone::Info, Icon::Kernel, |ui| {
            widgets::label(
                ui,
                "No installed kernel images were found in /boot.",
                Txt::Body,
                t.text_muted,
            );
        });
        return None;
    }

    widgets::list(ui, false, |ui| {
        for (idx, k) in rows.iter().enumerate() {
            let is_running = running_release == Some(k.release.as_str());
            let is_incomplete = model
                .boot_triads
                .get(&k.release)
                .is_some_and(|r| matches!(r.verdict, TriadVerdict::Incomplete { .. }));
            let is_purge_candidate = model.retention.as_ref().is_some_and(|plan| {
                plan.purge_candidates
                    .iter()
                    .any(|d| d.release.release == k.release)
            });

            let sub = if k.flavor.is_empty() {
                format!("Version {}", k.version)
            } else {
                format!("Version {} ({})", k.version, k.flavor)
            };
            widgets::row(
                ui,
                idx == 0,
                false,
                |ui| {
                    let tone = if is_incomplete {
                        Tone::Warn
                    } else if is_running {
                        Tone::On
                    } else {
                        Tone::Neutral
                    };
                    widgets::tile(ui, Icon::Kernel, tone, false, size::TILE);
                },
                |ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, &k.release, Txt::Label, t.text);
                            if is_running {
                                widgets::badge(ui, "Running", Tone::Ok, None);
                                widgets::badge(ui, "Protected", Tone::Accent, Some(Icon::Shield));
                            }
                            if is_incomplete {
                                widgets::badge(ui, "Incomplete triad", Tone::Warn, None);
                            } else if is_purge_candidate {
                                widgets::badge(ui, "Older", Tone::Neutral, None);
                            }
                        });
                        widgets::label(ui, sub, Txt::Small, t.text_muted);
                    });
                },
                |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        // Never offer removal for the running kernel.
                        if !is_running && is_purge_candidate {
                            let rm_label = format!("Remove {}", k.release);
                            if widgets::button(ui, &rm_label, None, Kind::Ghost, Size::Small)
                                .clicked()
                            {
                                selected = Some(KernelPageAction::RemoveKernel(k.release.clone()));
                            }
                        }
                        let label = format!("Inspect {}", k.release);
                        if widgets::button(ui, &label, None, Kind::Ghost, Size::Small).clicked() {
                            selected = Some(KernelPageAction::SelectKernel(k.release.clone()));
                        }
                    });
                },
            );
        }
    });

    selected
}

fn show_boot_space(ui: &mut Ui, model: &KernelPageModel, t: &Tokens) {
    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_KRN_BOOT_SPACE_CAP),
        false,
    );

    let low = model.boot_free_bytes.is_some_and(|b| b < BOOT_LOW_BYTES);

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            let tone = if low { Tone::Warn } else { Tone::Neutral };
            widgets::tile(ui, Icon::Disk, tone, true, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(
                    ui,
                    crate::tr(ui, debian_update_i18n::Key::GUI_KRN_BOOT_PART_TITLE),
                    Txt::Title,
                    t.text,
                );
                match (model.boot_free_bytes, model.boot_total_bytes) {
                    (Some(free), Some(total)) => {
                        widgets::label(
                            ui,
                            format!("{} free of {} total", bytes(free), bytes(total)),
                            Txt::Body,
                            t.text_muted,
                        );
                    }
                    (Some(free), None) => {
                        widgets::label(
                            ui,
                            format!("{} free", bytes(free)),
                            Txt::Body,
                            t.text_muted,
                        );
                    }
                    (None, Some(total)) => {
                        widgets::label(
                            ui,
                            format!("{} total (free space unavailable)", bytes(total)),
                            Txt::Body,
                            t.text_muted,
                        );
                    }
                    (None, None) => {
                        widgets::label(
                            ui,
                            "Boot partition space could not be read.",
                            Txt::Body,
                            t.text_muted,
                        );
                    }
                }
            });
        });

        if let (Some(free), Some(total)) = (model.boot_free_bytes, model.boot_total_bytes)
            && total > 0
        {
            let used_fraction = (total.saturating_sub(free) as f32 / total as f32).clamp(0.0, 1.0);
            paint_usage_bar(ui, used_fraction, low, t);
        }

        if low {
            widgets::notice(ui, Tone::Warn, Icon::Disk, |ui| {
                widgets::label(
                ui,
                crate::tr(ui, debian_update_i18n::Key::GUI_KRN_BOOT_LOW),
                Txt::Label,
                t.text,
            );
                widgets::label(
                    ui,
                    "Less than 250 MB is free in /boot. Future kernel updates may fail until older kernels are cleaned up.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        }
    });
}

fn paint_usage_bar(ui: &mut Ui, fraction: f32, warn: bool, t: &Tokens) {
    let h = 6.0;
    let w = ui.available_width().max(1.0);
    let (rect, _) = ui.allocate_exact_size(vec2(w, h), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let p = ui.painter();
    let r = corner(t.r(radius::PILL));
    p.rect_filled(rect, r, t.well);
    if fraction > 0.0 {
        let fill_w = (rect.width() * fraction).max(h.min(rect.width()));
        let fill_rect = Rect::from_min_size(rect.min, vec2(fill_w, rect.height()));
        let fill = if warn { t.warning } else { t.accent };
        p.rect_filled(fill_rect, r, fill);
    }
}

fn show_nvidia_coherence(ui: &mut Ui, model: &KernelPageModel, t: &Tokens) {
    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_NV_TITLE),
        false,
    );

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;
        match (&model.nvidia_loaded, &model.nvidia_installed) {
            (None, None) => {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, Icon::Gpu, Tone::Neutral, true, size::TILE);
                    widgets::title_sub(
                        ui,
                        "No NVIDIA driver detected",
                        Some("Neither a loaded NVIDIA kernel module nor an installed NVIDIA driver package was found."),
                        t,
                    );
                });
            }
            (Some(loaded), Some(installed)) if loaded == installed => {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, Icon::Gpu, Tone::Ok, true, size::TILE);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(ui, "NVIDIA driver aligned", Txt::Title, t.text);
                            widgets::badge(ui, "Matching", Tone::Ok, Some(Icon::Check));
                        });
                        widgets::label(
                            ui,
                            format!(
                                "Loaded module and installed driver both match version {loaded}."
                            ),
                            Txt::Body,
                            t.text_muted,
                        );
                    });
                });
            }
            (loaded, installed) => {
                let loaded_str = loaded.as_deref().unwrap_or("none");
                let installed_str = installed.as_deref().unwrap_or("none");
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, Icon::Gpu, Tone::Warn, true, size::TILE);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = space::XS;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label_line(
                                ui,
                                "NVIDIA driver version mismatch",
                                Txt::Title,
                                t.text,
                            );
                            widgets::badge(ui, "Restart advised", Tone::Warn, None);
                        });
                        widgets::label(
                            ui,
                            format!(
                                "Loaded module: {loaded_str}. Installed driver: {installed_str}."
                            ),
                            Txt::Body,
                            t.text_muted,
                        );
                    });
                });
                widgets::notice(ui, Tone::Warn, Icon::Restart, |ui| {
                    widgets::label(
                        ui,
                        "The running NVIDIA module differs from the version installed on disk. Restart your computer so graphics apps use the matching driver.",
                        Txt::Small,
                        t.text,
                    );
                });
            }
        }
    });
}

fn secure_boot_badge(sb: SecureBoot) -> (&'static str, Tone) {
    match sb {
        SecureBoot::Enabled => ("Secure Boot enabled", Tone::Ok),
        SecureBoot::Disabled => ("Secure Boot disabled", Tone::Neutral),
        SecureBoot::Unknown => ("Secure Boot unknown", Tone::Warn),
    }
}

fn mok_badge(mok: MokState) -> (&'static str, Tone) {
    match mok {
        MokState::NotNeeded => ("MOK not needed", Tone::Neutral),
        MokState::Enrolled => ("MOK enrolled", Tone::Ok),
        MokState::Pending => ("MOK pending reboot", Tone::Info),
        MokState::Missing => ("MOK missing", Tone::Warn),
        MokState::Unknown => ("MOK state unknown", Tone::Warn),
    }
}

fn mok_needs_attention(model: &KernelPageModel) -> bool {
    match &model.secureboot {
        None => !model.unsigned_dkms.is_empty(),
        Some(sb) => match sb.secure_boot {
            SecureBoot::Disabled => false,
            SecureBoot::Unknown => true,
            SecureBoot::Enabled => {
                sb.mok_state != MokState::Enrolled
                    || sb.keypair.is_none()
                    || !model.unsigned_dkms.is_empty()
            }
        },
    }
}

fn show_mok_three_steps(ui: &mut Ui, model: &KernelPageModel, t: &Tokens) {
    let sb_state = model.secureboot.as_ref().map(|s| s.secure_boot);
    let mok_state = model.secureboot.as_ref().map(|s| s.mok_state);
    let has_keypair = model
        .secureboot
        .as_ref()
        .is_some_and(|s| s.keypair.is_some());
    let unsigned_count = model.unsigned_dkms.len();

    let (step1_status, step1_tone) = match sb_state {
        Some(SecureBoot::Disabled) => ("Not needed", Tone::Neutral),
        Some(SecureBoot::Enabled) if has_keypair => ("Ready", Tone::Ok),
        Some(SecureBoot::Enabled) => ("Missing", Tone::Warn),
        _ => ("Unprobed", Tone::Neutral),
    };

    let (step2_status, step2_tone) = match (sb_state, mok_state) {
        (Some(SecureBoot::Disabled), _) | (_, Some(MokState::NotNeeded)) => {
            ("Not needed", Tone::Neutral)
        }
        (_, Some(MokState::Enrolled)) => ("Enrolled", Tone::Ok),
        (_, Some(MokState::Pending)) => ("Pending reboot", Tone::Info),
        (_, Some(MokState::Missing)) => ("Not enrolled", Tone::Warn),
        (_, Some(MokState::Unknown)) => ("Unknown", Tone::Warn),
        _ => ("Unprobed", Tone::Neutral),
    };

    let (step3_status, step3_tone) = match sb_state {
        Some(SecureBoot::Disabled) => ("Not needed".to_owned(), Tone::Neutral),
        _ if unsigned_count == 0 => ("All signed".to_owned(), Tone::Ok),
        _ => (format!("{unsigned_count} unsigned"), Tone::Warn),
    };

    let steps = [
        ("1. Signing keypair", step1_status.to_owned(), step1_tone),
        (
            "2. Firmware enrollment",
            step2_status.to_owned(),
            step2_tone,
        ),
        ("3. DKMS module signatures", step3_status, step3_tone),
    ];

    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = space::XS;
        for (label, status, tone) in steps {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                widgets::label_line(ui, label, Txt::Small, t.text);
                widgets::badge(ui, &status, tone, None);
            });
        }
    });
}

fn show_secure_boot(ui: &mut Ui, model: &KernelPageModel, t: &Tokens) -> bool {
    let mut enroll_requested = false;
    widgets::section_cap(
        ui,
        crate::tr(ui, debian_update_i18n::Key::GUI_KRN_SECURE_BOOT_CAP),
        false,
    );

    let needs_attention = mok_needs_attention(model);

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        let mut details_open = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            let tile_tone = if needs_attention {
                Tone::Warn
            } else {
                match model.secureboot.as_ref().map(|s| s.secure_boot) {
                    Some(SecureBoot::Enabled) => Tone::Ok,
                    Some(SecureBoot::Unknown) => Tone::Warn,
                    Some(SecureBoot::Disabled) | None => Tone::Neutral,
                }
            };
            widgets::tile(ui, Icon::Shield, tile_tone, true, size::TILE);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                details_open = expander_open(ui, "secureboot-mok", needs_attention);

                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(
                    ui,
                    crate::tr(ui, debian_update_i18n::Key::GUI_KRN_SECURE_BOOT_TITLE),
                    Txt::Title,
                    t.text,
                );
                    if let Some(sb) = &model.secureboot {
                        let (sb_text, sb_tone) = secure_boot_badge(sb.secure_boot);
                        let (mok_text, mok_tone) = mok_badge(sb.mok_state);
                        widgets::badge(ui, sb_text, sb_tone, None);
                        widgets::badge(ui, mok_text, mok_tone, None);
                    }
                });
            });
        });

        if model.secureboot.is_none() {
            widgets::label(
                ui,
                "Secure Boot status has not been probed yet.",
                Txt::Body,
                t.text_muted,
            );
        }

        if needs_attention {
            let (notice_tone, notice_msg) = match &model.secureboot {
                Some(sb) if sb.secure_boot == SecureBoot::Unknown => (
                    Tone::Warn,
                    "Secure Boot firmware state could not be confirmed from efivars.".to_owned(),
                ),
                Some(sb) if sb.mok_state == MokState::Pending => (
                    Tone::Info,
                    "MOK enrollment is queued. Restart your computer and confirm the blue MOK Manager prompt.".to_owned(),
                ),
                Some(sb) if sb.keypair.is_none() || sb.mok_state == MokState::Missing => (
                    Tone::Warn,
                    "Secure Boot is enabled, but no enrolled MOK signing key was confirmed.".to_owned(),
                ),
                Some(sb) if sb.mok_state == MokState::Unknown => (
                    Tone::Warn,
                    "Secure Boot is enabled, but mokutil could not confirm MOK enrollment.".to_owned(),
                ),
                _ => (
                    Tone::Warn,
                    format!(
                        "{} out-of-tree DKMS module(s) are unsigned and will not load under Secure Boot.",
                        model.unsigned_dkms.len()
                    ),
                ),
            };
            widgets::notice(ui, notice_tone, Icon::Shield, |ui| {
                widgets::label(ui, notice_msg, Txt::Small, t.text);
            });
        }

        if details_open {
            show_mok_three_steps(ui, model, t);

            if let Some(sb) = &model.secureboot
                && let Some(kp) = &sb.keypair
            {
                widgets::label(
                    ui,
                    format!("Signing certificate: {}", kp.cert.display()),
                    Txt::Mono,
                    t.text_muted,
                );
            }

            let unsigned_count = model.unsigned_dkms.len();
            let dkms_text = if unsigned_count == 0 {
                "Unsigned DKMS modules: 0".to_owned()
            } else {
                format!(
                    "Unsigned DKMS modules: {unsigned_count} ({})",
                    model.unsigned_dkms.join(", ")
                )
            };
            widgets::label(ui, dkms_text, Txt::Small, t.text_muted);

            ui.add_space(space::XS);
            let resp = widgets::button(
                ui,
                "Sign and enroll modules",
                Some(Icon::Shield),
                Kind::Normal,
                Size::Small,
            )
            .on_hover_text(
                "Set up Secure Boot signing for custom kernel modules",
            );
            if resp.clicked() {
                enroll_requested = true;
            }
        }
    });
    enroll_requested
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::bootverify::{TriadCheckItem, TriadDefect};
    use debian_update_core::eac;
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
    fn kernels_page_renders_protected_running_kernel_low_boot_nvidia_and_secureboot() {
        let running = KernelRelease::parse("6.17.9-cachyos-norse").expect("running kernel");
        let fallback = KernelRelease::parse("6.17.7+deb14-amd64").expect("fallback kernel");
        let retention = cachyos::plan_retention(&running, &[fallback.clone(), running.clone()]);
        let model = KernelPageModel {
            running: Some(running.clone()),
            installed: vec![fallback, running],
            boot_free_bytes: Some(180 * 1000 * 1000),
            boot_total_bytes: Some(1_000 * 1000 * 1000),
            nvidia_loaded: Some("580.95.05".to_owned()),
            nvidia_installed: Some("580.105.08".to_owned()),
            secureboot: Some(SecureBootStatus {
                secure_boot: SecureBoot::Enabled,
                mok_state: MokState::Enrolled,
                keypair: Some(KeyPair {
                    key: PathBuf::from("/var/lib/dkms/mok.key"),
                    cert: PathBuf::from("/var/lib/dkms/mok.pub"),
                }),
            }),
            unsigned_dkms: vec!["nvidia-drm.ko.xz".to_owned()],
            cpu_level: Some(CpuLevel::Znver4),
            boot_triads: BTreeMap::new(),
            retention: Some(retention),
            lockdown_risk: None,
            eac: None,
            deckify_supported: false,
        };

        let mut h = Harness::builder()
            .with_size([960.0, 1000.0])
            .build_ui(move |ui| {
                let _ = show_kernels_page(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Inspect 6.17.9-cachyos-norse")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Protected")
                .is_some()
        );
        assert!(h.query_by_role_and_label(Role::Label, "znver4").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "1. Signing keypair")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Sign and enroll modules")
                .is_some()
        );
        // Never offer a Remove button for the running kernel.
        assert!(h.query_by_role_and_label(Role::Button, "Remove").is_none());
    }

    #[test]
    fn healthy_mok_and_platform_stay_collapsed_behind_details_expander() {
        let running = KernelRelease::parse("6.17.9+deb14-amd64").expect("running kernel");
        let retention = cachyos::plan_retention(&running, std::slice::from_ref(&running));
        let mut boot_triads = BTreeMap::new();
        boot_triads.insert(
            running.release.clone(),
            TriadReport {
                release: running.release.clone(),
                vmlinuz_path: PathBuf::from("/boot/vmlinuz-6.17.9+deb14-amd64"),
                initrd_path: PathBuf::from("/boot/initrd.img-6.17.9+deb14-amd64"),
                defects: Vec::new(),
                verdict: TriadVerdict::BootReady,
            },
        );
        let model = KernelPageModel {
            running: Some(running.clone()),
            installed: vec![running],
            boot_free_bytes: Some(500 * 1000 * 1000),
            boot_total_bytes: Some(1_000 * 1000 * 1000),
            nvidia_loaded: None,
            nvidia_installed: None,
            secureboot: Some(SecureBootStatus {
                secure_boot: SecureBoot::Enabled,
                mok_state: MokState::Enrolled,
                keypair: Some(KeyPair {
                    key: PathBuf::from("/var/lib/dkms/mok.key"),
                    cert: PathBuf::from("/var/lib/dkms/mok.pub"),
                }),
            }),
            unsigned_dkms: Vec::new(),
            cpu_level: Some(CpuLevel::V3),
            boot_triads,
            retention: Some(retention),
            lockdown_risk: None,
            eac: None,
            deckify_supported: false,
        };

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_kernels_page(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Label, "v3").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Secure Boot enabled")
                .is_some()
        );
        // Healthy 3-step MOK checklist is collapsed behind the Details expander by default.
        assert!(
            h.query_by_role_and_label(Role::Label, "1. Signing keypair")
                .is_none()
        );
        let details_buttons: Vec<_> = h
            .query_all_by_role_and_label(Role::Button, "Details")
            .collect();
        assert_eq!(details_buttons.len(), 2);
    }

    #[test]
    fn incomplete_boot_triad_surfaces_warning_without_expanding() {
        let running = KernelRelease::parse("6.17.9+deb14-amd64").expect("running kernel");
        let mut boot_triads = BTreeMap::new();
        boot_triads.insert(
            running.release.clone(),
            TriadReport {
                release: running.release.clone(),
                vmlinuz_path: PathBuf::from("/boot/vmlinuz-6.17.9+deb14-amd64"),
                initrd_path: PathBuf::from("/boot/initrd.img-6.17.9+deb14-amd64"),
                defects: vec![TriadDefect {
                    item: TriadCheckItem::InitrdImage,
                    message: "initrd image is missing".to_owned(),
                }],
                verdict: TriadVerdict::Incomplete {
                    defects: vec!["initrd image is missing".to_owned()],
                },
            },
        );
        let model = KernelPageModel {
            running: Some(running.clone()),
            installed: vec![running],
            cpu_level: Some(CpuLevel::Baseline),
            boot_triads,
            ..KernelPageModel::default()
        };

        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let _ = show_kernels_page(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(h.query_by_role_and_label(Role::Label, "baseline").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Boot triad incomplete")
                .is_some()
        );
    }

    #[test]
    fn kernels_page_handles_empty_and_absent_nvidia_cleanly() {
        let model = KernelPageModel::default();
        let mut h = Harness::builder()
            .with_size([900.0, 700.0])
            .build_ui(move |ui| {
                let _ = show_kernels_page(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_role_and_label(Role::Button, "Refresh").is_some());
    }

    #[test]
    fn kernels_eac_tab_renders_status_and_controls_cleanly() {
        let model = KernelPageModel {
            cpu_level: Some(CpuLevel::Znver4),
            eac: Some(EacBootloaderStatus {
                verdict: eac::EacVerdict::NeedsSetup,
                eac_kernel_installed: None,
                cert_enrolled_uefi_db: false,
                tpm2_present: true,
                iommu_enforcing: true,
                secure_boot_enabled: true,
                recovery_key_risk: false,
                eac_boot_entry_staged: false,
                findings: vec!["CachyOS EAC kernel is not installed yet.".to_owned()],
            }),
            ..KernelPageModel::default()
        };
        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut state = KernelCachyOsState {
                    active_tab: KernelsTab::Eac,
                    ..KernelCachyOsState::default()
                };
                let _ = show_kernels_page_with_cachyos(ui, &model, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(
            h.query_by_role_and_label(Role::Button, "Set up CachyOS EAC mode")
                .is_some()
        );
        let reboot_btn = h
            .query_by_role_and_label(Role::Button, "Reboot into EAC mode (once)")
            .expect("reboot button present");
        assert!(
            reboot_btn.accesskit_node().is_disabled(),
            "Reboot into EAC must stay disabled until RustGuard confirms EAC is installed & staged"
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Remove EAC mode")
                .is_none(),
            "Remove EAC mode must stay hidden when EAC is not installed"
        );
    }

    #[test]
    fn kernels_eac_tab_shows_ready_badge_when_staged_on_grub_even_if_plan_verdict_is_needs_setup() {
        let model = KernelPageModel {
            cpu_level: Some(CpuLevel::Znver4),
            eac: Some(EacBootloaderStatus {
                verdict: eac::EacVerdict::NeedsSetup,
                eac_kernel_installed: Some("6.19.2-cachyos-eac".to_owned()),
                cert_enrolled_uefi_db: true,
                tpm2_present: true,
                iommu_enforcing: true,
                secure_boot_enabled: true,
                recovery_key_risk: false,
                eac_boot_entry_staged: true,
                findings: vec![
                    "GRUB EAC support is experimental; Limine or systemd-boot is recommended."
                        .to_owned(),
                ],
            }),
            ..KernelPageModel::default()
        };
        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut state = KernelCachyOsState {
                    active_tab: KernelsTab::Eac,
                    ..KernelCachyOsState::default()
                };
                let _ = show_kernels_page_with_cachyos(ui, &model, &mut state);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_role_and_label(Role::Label, "Ready").is_some());
        assert!(
            h.query_by_role_and_label(Role::Label, "Needs setup")
                .is_none()
        );
        let reboot_btn = h
            .query_by_role_and_label(Role::Button, "Reboot into EAC mode (once)")
            .expect("reboot button");
        assert!(!reboot_btn.accesskit_node().is_disabled());
        assert!(
            h.query_by_role_and_label(Role::Button, "Remove EAC mode")
                .is_some()
        );
    }

    #[test]
    fn deckify_track_is_hidden_on_non_handheld_desktop() {
        let model = KernelPageModel {
            cpu_level: Some(CpuLevel::V4),
            deckify_supported: false,
            ..KernelPageModel::default()
        };
        let state = std::rc::Rc::new(std::cell::RefCell::new(KernelCachyOsState {
            selected_track: CachyOsTrack::Deckify,
            ..KernelCachyOsState::default()
        }));
        let state_ref = std::rc::Rc::clone(&state);
        let mut h = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut st = state_ref.borrow_mut();
                let _ = show_kernels_page_with_cachyos(ui, &model, &mut st);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_role_and_label(Role::Tab, "Deckify").is_none());
        assert_eq!(state.borrow().selected_track, CachyOsTrack::Standard);
    }

    #[test]
    fn deckify_track_is_visible_on_supported_handheld_or_when_installed() {
        let handheld_model = KernelPageModel {
            cpu_level: Some(CpuLevel::Znver4),
            deckify_supported: true,
            ..KernelPageModel::default()
        };
        let mut h1 = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut st = KernelCachyOsState::default();
                let _ = show_kernels_page_with_cachyos(ui, &handheld_model, &mut st);
            });
        h1.run();
        assert_all_controls_named(&h1);
        assert!(h1.query_by_role_and_label(Role::Tab, "Deckify").is_some());

        let installed_deckify =
            KernelRelease::parse("7.3.7-2-cachyos-deckify-norse").expect("deckify kernel");
        let installed_model = KernelPageModel {
            running: Some(installed_deckify.clone()),
            installed: vec![installed_deckify],
            cpu_level: Some(CpuLevel::V4),
            deckify_supported: false,
            ..KernelPageModel::default()
        };
        let mut h2 = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut st = KernelCachyOsState::default();
                let _ = show_kernels_page_with_cachyos(ui, &installed_model, &mut st);
            });
        h2.run();
        assert_all_controls_named(&h2);
        assert!(h2.query_by_role_and_label(Role::Tab, "Deckify").is_some());
    }

    #[test]
    fn kernels_page_enables_ubuntu_noble_cachyos_and_blocks_popos_kernelstub() {
        use debian_update_core::sysroot::SysRoot;
        use debian_update_core::testkit::TempDir;

        let noble_tmp = TempDir::new("kernels-noble").expect("tmp");
        let noble_root = SysRoot::at(noble_tmp.path());
        std::fs::create_dir_all(noble_root.path("/etc")).expect("mkdir");
        std::fs::write(
            noble_root.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        )
        .expect("os-release");
        let noble_profile = DistroProfile::detect(&noble_root);

        let model = KernelPageModel {
            cpu_level: Some(CpuLevel::V3),
            ..KernelPageModel::default()
        };
        let mut h_noble = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut st = KernelCachyOsState::default();
                let _ = show_kernels_page_with_profile(ui, &model, &mut st, Some(&noble_profile));
            });
        h_noble.run();
        assert_all_controls_named(&h_noble);
        let install_btn = h_noble
            .query_by_role_and_label(Role::Button, "Install / update CachyOS (Standard)")
            .expect("CachyOS install button");
        assert!(!install_btn.accesskit_node().is_disabled());

        let pop_tmp = TempDir::new("kernels-popos").expect("tmp");
        let pop_root = SysRoot::at(pop_tmp.path());
        std::fs::create_dir_all(pop_root.path("/etc/kernelstub")).expect("mkdir");
        std::fs::write(
            pop_root.path("/etc/os-release"),
            "ID=pop\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Pop!_OS 24.04 LTS\"\n",
        )
        .expect("os-release");
        std::fs::write(pop_root.path("/etc/kernelstub/configuration"), "{}").expect("cfg");
        let pop_profile = DistroProfile::detect(&pop_root);

        let model_pop = KernelPageModel {
            cpu_level: Some(CpuLevel::V3),
            ..KernelPageModel::default()
        };
        let mut h_pop = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut st = KernelCachyOsState::default();
                let _ = show_kernels_page_with_profile(ui, &model_pop, &mut st, Some(&pop_profile));
            });
        h_pop.run();
        assert_all_controls_named(&h_pop);
        let pop_install_btn = h_pop
            .query_by_role_and_label(Role::Button, "Install / update CachyOS (Standard)")
            .expect("CachyOS install button");
        assert!(pop_install_btn.accesskit_node().is_disabled());
    }

    #[test]
    fn kernels_page_shows_distro_stock_track_and_disables_eac_remove_when_running_eac() {
        use debian_update_core::sysroot::SysRoot;
        use debian_update_core::testkit::TempDir;

        let kubuntu_tmp = TempDir::new("kernels-kubuntu").expect("tmp");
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

        let generic = KernelRelease::parse("7.3.0-11-generic").expect("generic kernel");
        let stock_model = KernelPageModel {
            running: Some(generic.clone()),
            installed: vec![generic],
            cpu_level: Some(CpuLevel::Znver4),
            ..KernelPageModel::default()
        };
        let mut h_stock = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut st = KernelCachyOsState::default();
                let _ = show_kernels_page_with_profile(
                    ui,
                    &stock_model,
                    &mut st,
                    Some(&kubuntu_profile),
                );
            });
        h_stock.run();
        assert_all_controls_named(&h_stock);
        assert!(
            h_stock
                .query_by_role_and_label(Role::Label, "Kubuntu stock")
                .is_some()
        );
        assert!(
            h_stock
                .query_by_role_and_label(Role::Label, "Debian stock")
                .is_none()
        );

        let eac_running =
            KernelRelease::parse("7.3.7-3-cachyos-eac").expect("eac kernel release");
        let eac_model = KernelPageModel {
            running: Some(eac_running),
            cpu_level: Some(CpuLevel::Znver4),
            eac: Some(EacBootloaderStatus {
                verdict: eac::EacVerdict::NeedsSetup,
                eac_kernel_installed: Some("7.3.7-3-cachyos-eac".to_owned()),
                cert_enrolled_uefi_db: true,
                tpm2_present: true,
                iommu_enforcing: true,
                secure_boot_enabled: true,
                recovery_key_risk: false,
                eac_boot_entry_staged: false,
                findings: Vec::new(),
            }),
            ..KernelPageModel::default()
        };
        let mut h_eac = Harness::builder()
            .with_size([960.0, 900.0])
            .build_ui(move |ui| {
                let mut st = KernelCachyOsState {
                    active_tab: KernelsTab::Eac,
                    ..KernelCachyOsState::default()
                };
                let _ = show_kernels_page_with_cachyos(ui, &eac_model, &mut st);
            });
        h_eac.run();
        assert_all_controls_named(&h_eac);
        let remove_btn = h_eac
            .query_by_role_and_label(Role::Button, "Remove EAC mode")
            .expect("Remove EAC mode button shown when EAC kernel is installed");
        assert!(
            remove_btn.accesskit_node().is_disabled(),
            "Remove EAC mode must be disabled while booted into an EAC kernel"
        );
    }
}
