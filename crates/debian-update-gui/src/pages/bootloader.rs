//! Read-only Bootloader (GRUB + Limine coexistence) and Snapper view for embedding in Doctor
//! tabs (Phase 13C of `docs/research/limine_sbctl_dracut_debian.md` §7.3).
//!
//! Strictly read-only: omits page-level `head()` chrome so it embeds cleanly inside
//! `Page::Doctor` tabs, returns [`BootloaderViewAction`] intent values routed through
//! privileged helper verbs, and never executes shell commands directly. Every colour
//! comes from [`theme::Tokens`].

use debian_update_core::distro::DistroProfile;
use debian_update_core::eac;
use debian_update_core::grub;
use debian_update_core::helper_dispatch;
use debian_update_core::kernel;
use debian_update_core::limine::{
    self, EspCapacityTier, EspProbe, LimineZone1Config, OverlayBootLock, SignerMode,
    classify_esp_capacity,
};
use debian_update_core::refind::{self, RefindConfig};
use debian_update_core::sdboot::{InitramfsOverlaySupport, SdBootConfig, SdBootProfile};
use debian_update_core::shield::{
    self, EacNonSystemdAdapterWrite, EacSystemdSetupWrite, GrubConfigAndHookWrite,
    LimineEspAndHookWrite, RefindEspAndHookWrite, SdbootEspAndHookWrite, ShieldVerdict,
};
use debian_update_core::sysroot::SysRoot;
use debian_update_i18n::{I18n, Key};
use eframe::egui::{
    self, Align, ColorImage, FontId, Id, Layout, Margin, Pos2, Rect, Role, Sense, Stroke,
    StrokeKind, TextureHandle, TextureOptions, Ui, WidgetInfo, pos2, vec2,
};

use crate::help_card::{self, HelpCardSpec};
use crate::icons::Icon;
use crate::theme::paint::{self, corner};
use crate::theme::{self, Tokens, radius, size, space};
use crate::widgets::{self, FloatingApplyAction, Kind, Size, Tone, Txt};

/// Read-only EAC Linux v2 (CachyOS alongside GRUB) status for [`BootloaderOverviewModel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EacBootloaderStatus {
    /// Readiness verdict from [`eac::plan_eac_setup`].
    pub verdict: eac::EacVerdict,
    /// Installed `*-cachyos-eac*` kernel release, if any.
    pub eac_kernel_installed: Option<String>,
    /// True when the CachyOS EAC CA is enrolled directly in UEFI `db` (never MOK).
    pub cert_enrolled_uefi_db: bool,
    /// True when TPM 2.0 is detected.
    pub tpm2_present: bool,
    /// True when IOMMU is enabled without passthrough.
    pub iommu_enforcing: bool,
    /// True when UEFI Secure Boot is active.
    pub secure_boot_enabled: bool,
    /// True when LUKS TPM PCR binding or Windows BitLocker recovery risk is detected.
    pub recovery_key_risk: bool,
    /// True when `/boot/efi/EFI/cachyos-eac/systemd-bootx64.efi` is staged on the ESP.
    pub eac_boot_entry_staged: bool,
    /// Short finding summaries from [`eac::plan_eac_setup`].
    pub findings: Vec<String>,
}

impl EacBootloaderStatus {
    /// Returns `true` only after RustGuard confirms that both `linux-cachyos-eac` is installed
    /// and the isolated `EFI/cachyos-eac/systemd-bootx64.efi` boot entry is staged.
    #[must_use]
    pub fn is_installed_and_staged(&self) -> bool {
        self.eac_boot_entry_staged && self.eac_kernel_installed.is_some()
    }

    /// Computes the UI status badge label and tone without falsely showing `"Needs setup"` on
    /// GRUB hosts where EAC is already installed, staged, and enrolled (e.g. while booted into
    /// the daily Debian kernel or when `plan_eac_setup` flagged `ExperimentalGrub`).
    #[must_use]
    pub fn effective_badge(&self) -> (&'static str, Tone) {
        match self.verdict {
            eac::EacVerdict::Blocked => ("Blocked", Tone::Warn),
            eac::EacVerdict::NeedsFirmware => ("Firmware setup needed", Tone::Warn),
            eac::EacVerdict::Ready => ("Ready", Tone::Ok),
            eac::EacVerdict::NeedsSetup => {
                if self.is_installed_and_staged() {
                    if self.cert_enrolled_uefi_db
                        && self.secure_boot_enabled
                        && self.tpm2_present
                        && self.iommu_enforcing
                    {
                        ("Ready", Tone::Ok)
                    } else if !self.cert_enrolled_uefi_db {
                        ("CA enrollment needed", Tone::Warn)
                    } else {
                        ("Firmware setup needed", Tone::Warn)
                    }
                } else {
                    ("Needs setup", Tone::Neutral)
                }
            }
        }
    }
}

/// Read-only view model rendered by [`show_bootloader_view`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootloaderOverviewModel {
    /// Probed Debian EFI System Partition state.
    pub esp: EspProbe,
    /// Total ESP capacity in MiB, when known.
    pub esp_total_mb: Option<u64>,
    /// Free ESP capacity in MiB, when known.
    pub esp_free_mb: Option<u64>,
    /// True when Debian GRUB (`/EFI/debian` and `/boot/grub`) is present.
    pub grub_present: bool,
    /// Number of detected GRUB menu entries.
    pub grub_entry_count: usize,
    /// Effective `GRUB_CMDLINE_LINUX_DEFAULT` kernel parameters.
    pub grub_cmdline_default: String,
    /// Effective read-only `GRUB_CMDLINE_LINUX` kernel parameters.
    pub grub_cmdline_linux: String,
    /// True when `/etc/default/grub.d/95-norse-cmdline.cfg` is present.
    pub grub_drop_in_present: bool,
    /// True when Limine files are deployed in `/EFI/limine/`.
    pub limine_deployed: bool,
    /// True when Limine is enabled as active/synced bootloader.
    pub limine_enabled: bool,
    /// Active Secure Boot signing mode.
    pub signer_mode: SignerMode,
    /// True when UEFI Secure Boot is currently enabled.
    pub secure_boot_enabled: bool,
    /// True when the local MOK certificate is enrolled (Mode 1).
    pub mok_enrolled: bool,
    /// Stray `limine.conf` paths on the ESP that could shadow `/EFI/limine/limine.conf`.
    pub shadowing_menus: Vec<String>,
    /// Ephemeral overlay (`LiveOS_rootfs`) or read-only snapshot boot lock state.
    pub overlay_lock: OverlayBootLock,
    /// Active Snapper boot integration policy label.
    pub snapper_policy: String,
    /// Configured Snapper boot menu snapshot depth.
    pub snapper_depth: u8,
    /// Human-readable dual-loader triad verification summary.
    pub dual_verdict_summary: String,
    /// True when `dracut` is installed (enables `rd.overlay` snapshot boot).
    pub dracut_installed: bool,
    /// Optional read-only EAC Linux v2 (alongside GRUB) readiness snapshot.
    pub eac: Option<EacBootloaderStatus>,
    /// Current Zone 1 appearance, cmdline, snapshot, and entry-order config from `/etc/default/norse-limine`.
    pub limine_zone1: LimineZone1Config,
    /// Installed non-EAC kernel releases available for Zone 2 ordering & live preview.
    pub installed_non_eac_kernels: Vec<String>,
    /// True when Norse unified `systemd-boot` files are deployed on the ESP.
    pub sdboot_deployed: bool,
    /// True when Norse unified `systemd-boot` is the active default boot entry.
    pub sdboot_active: bool,
    /// Active or configured `systemd-boot` deployment profile.
    pub sdboot_profile: SdBootProfile,
    /// Current `systemd-boot` configuration parsed from `/etc/default/norse-sdboot`.
    pub sdboot_config: SdBootConfig,
    /// Number of BLS Type #1 entries discovered under `loader/entries/`.
    pub sdboot_entry_count: usize,
    /// True when `loader/loader.conf` exists on the ESP.
    pub sdboot_loader_conf_present: bool,
    /// Detected initramfs overlay readiness (`dracut 70overlayfs` vs `initramfs-tools`).
    pub sdboot_dracut_overlay: InitramfsOverlaySupport,
    /// All installed kernel releases (including CachyOS EAC if installed) for `systemd-boot` Zone 2.
    pub sdboot_installed_kernels: Vec<String>,
    /// True when `rEFInd` files (`refind_x64.efi` or `refind.conf`) are deployed in `/EFI/refind/`.
    pub refind_deployed: bool,
    /// True when `rEFInd` is the active UEFI boot manager.
    pub refind_active: bool,
    /// True when `EFI/refind/drivers_x64/btrfs_x64.efi` is present on the ESP.
    pub refind_btrfs_driver: bool,
    /// True when EAC binaries (`EFI/cachyos-eac` and `vmlinuz-linux-cachyos-eac`) are hidden from rEFInd scan.
    pub refind_eac_hidden: bool,
    /// Observed `refind_x64.efi` signature verification state (`Some(true)` = signed/ok, `Some(false)` = unsigned/failed, `None` = not yet verified).
    pub refind_signed_ok: Option<bool>,
    /// Current `rEFInd` configuration parsed from `/etc/default/norse-refind`.
    pub refind_config: RefindConfig,
    /// Installed non-EAC kernel releases for `rEFInd` Zone 2 manual stanza ordering & live preview.
    pub refind_installed_kernels: Vec<String>,
}

/// Active step in the 4-step Norse Calm Glass Limine Guided Wizard (*Veileder*).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LimineWizardStep {
    /// Step 1: Read-only pre-check (0 `pkexec`).
    #[default]
    PreCheck,
    /// Step 2: Exact read-only file, BLAKE2b, and `sbctl` / EAC CA plan preview.
    PlanVerify,
    /// Step 3: Atomic `BootCommit` deploy + one-shot UEFI `BootNext` trial boot.
    DeployTestOnce,
    /// Step 4: Confirm trial boot and lock Limine in as `BootOrder` #1 (GRUB #2).
    ConfirmLockIn,
}

impl LimineWizardStep {
    /// Ordered list of all 4 wizard steps.
    pub const ALL: [LimineWizardStep; 4] = [
        Self::PreCheck,
        Self::PlanVerify,
        Self::DeployTestOnce,
        Self::ConfirmLockIn,
    ];

    fn title_key(self) -> Key {
        match self {
            Self::PreCheck => Key::LIMINE_WIZARD_STEP_1,
            Self::PlanVerify => Key::LIMINE_WIZARD_STEP_2,
            Self::DeployTestOnce => Key::LIMINE_WIZARD_STEP_3,
            Self::ConfirmLockIn => Key::LIMINE_WIZARD_STEP_4,
        }
    }
}

/// Persistent UI state for the 4-step Limine Guided Wizard (*Veileder*).
///
/// Probes local binary and UEFI `SetupMode` availability read-only (0 `pkexec`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimineWizardState {
    /// Current step in the 4-step stepper.
    pub step: LimineWizardStep,
    /// Whether `/opt/norse-apps/limine/bin/limine` is present.
    pub limine_bin_present: bool,
    /// Whether `/opt/norse-apps/sbctl/bin/sbctl` is present.
    pub sbctl_bin_present: bool,
    /// Observed UEFI `SetupMode` (`Some(true)` = Setup Mode, `Some(false)` = User Mode, `None` = non-UEFI/unreadable).
    pub setup_mode_active: Option<bool>,
}

impl Default for LimineWizardState {
    fn default() -> Self {
        Self::probe_readonly()
    }
}

impl LimineWizardState {
    /// Performs a fast, strictly read-only probe (0 `pkexec`) of local Limine/`sbctl` binaries
    /// and UEFI `SetupMode`.
    pub fn probe_readonly() -> Self {
        let limine_bin_present = std::path::Path::new(limine::CLEAN_LIMINE_BIN).is_file();
        let sbctl_bin_present = std::path::Path::new(limine::SBCTL_BIN).is_file();
        let setup_mode_active = std::fs::read(helper_dispatch::SETUP_MODE_EFIVAR)
            .ok()
            .map(|bytes| limine::parse_setup_mode_efivar(&bytes));
        Self {
            step: LimineWizardStep::PreCheck,
            limine_bin_present,
            sbctl_bin_present,
            setup_mode_active,
        }
    }

    /// Re-runs the read-only probe while preserving the current wizard step.
    pub fn refresh_readonly(&mut self) {
        let fresh = Self::probe_readonly();
        self.limine_bin_present = fresh.limine_bin_present;
        self.sbctl_bin_present = fresh.sbctl_bin_present;
        self.setup_mode_active = fresh.setup_mode_active;
    }
}

/// Persistent UI draft state for the GRUB `GRUB_CMDLINE_LINUX_DEFAULT` editor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrubCmdlineEditorState {
    /// Editable draft of `GRUB_CMDLINE_LINUX_DEFAULT`.
    pub draft: String,
    /// Last observed live value of `GRUB_CMDLINE_LINUX_DEFAULT`.
    pub original: String,
}

impl GrubCmdlineEditorState {
    /// Updates `original` from a live refresh and preserves any unsaved user edits in `draft`.
    pub fn sync_from_live(&mut self, current: &str) {
        if self.draft == self.original {
            self.draft = current.to_owned();
            self.original = current.to_owned();
        } else {
            self.original = current.to_owned();
        }
    }

    /// Initializes an editor state from the given command line string.
    pub fn from_cmdline(current: &str) -> Self {
        Self {
            draft: current.to_owned(),
            original: current.to_owned(),
        }
    }

    /// Returns `true` when the draft differs from the last observed live value.
    pub fn is_dirty(&self) -> bool {
        self.draft != self.original
    }
}

/// Stateful result of the on-demand `Check BLAKE2B` verification button.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LimineHashCheckUiState {
    /// Not yet checked in this session (neutral `Check BLAKE2B` button).
    #[default]
    Idle,
    /// Waiting for `pkexec debian-update-helper limine-check-hash`.
    Checking,
    /// All hashes and EFI enrollment verified (`BLAKE2B OK` in calm green).
    Ok(String),
    /// Hash drift, missing asset, or unenrolled EFI (`BLAKE2B NOT OK` in calm red + `Limine Update`).
    Error(String),
}

/// Top-level Bootloader page tabs — strictly isolated so GRUB, Limine, systemd-boot, and rEFInd never mix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootloaderTab {
    Grub,
    Limine,
    SystemdBoot,
    Refind,
}

impl BootloaderTab {
    pub const ALL: [BootloaderTab; 4] = [
        BootloaderTab::Grub,
        BootloaderTab::Limine,
        BootloaderTab::SystemdBoot,
        BootloaderTab::Refind,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            BootloaderTab::Grub => "GRUB",
            BootloaderTab::Limine => "Limine",
            BootloaderTab::SystemdBoot => "systemd-boot",
            BootloaderTab::Refind => "rEFInd",
        }
    }
}

/// Active Zone 1 tab inside the Limine Two-Zone Customizer card.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LimineCustomizerTab {
    #[default]
    Appearance,
    KernelParams,
    Snapshots,
}

/// Editable Limine color field currently expanded in the Color Manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimineColorField {
    Backdrop,
    TermBg,
    TermFg,
    SelectedFg,
    SelectedBg,
    Branding,
    Help,
}

/// Persistent UI state for the Limine Two-Zone Customizer & real-time boot menu preview.
#[derive(Clone)]
pub struct LimineCustomizerState {
    /// Editable Zone 1 draft config (appearance, colors, cmdline, snapper, Zone 2 order).
    pub config: LimineZone1Config,
    /// Last synced live Zone 1 config from `/etc/default/norse-limine`.
    pub original: LimineZone1Config,
    /// Active Zone 1 settings tab.
    pub active_tab: LimineCustomizerTab,
    /// Optional local wallpaper path chosen on host (hashed & copied to ESP on `Apply`).
    pub local_wallpaper_path: String,
    /// Color field whose interactive picker is currently open.
    pub active_color_field: Option<LimineColorField>,
    /// Highlighted row in the live boot menu preview.
    pub preview_selected_idx: usize,
    /// Stateful BLAKE2b hash verification button state.
    pub hash_state: LimineHashCheckUiState,
    /// Last path decoded into `wallpaper_texture`.
    wallpaper_loaded_key: String,
    /// Cached egui texture for the live wallpaper preview.
    wallpaper_texture: Option<TextureHandle>,
    /// Non-fatal note if the chosen wallpaper format cannot be previewed inline (e.g. JPEG).
    wallpaper_preview_note: Option<String>,
    /// Active drag index for Zone 2 drag-and-drop entry reordering.
    drag_source_idx: Option<usize>,
}

impl Default for LimineCustomizerState {
    fn default() -> Self {
        Self::from_config(LimineZone1Config::default())
    }
}

impl LimineCustomizerState {
    /// Initializes customizer draft state from a live [`LimineZone1Config`].
    pub fn from_config(cfg: LimineZone1Config) -> Self {
        Self {
            original: cfg.clone(),
            config: cfg,
            active_tab: LimineCustomizerTab::Appearance,
            local_wallpaper_path: String::new(),
            active_color_field: None,
            preview_selected_idx: 0,
            hash_state: LimineHashCheckUiState::Idle,
            wallpaper_loaded_key: String::new(),
            wallpaper_texture: None,
            wallpaper_preview_note: None,
            drag_source_idx: None,
        }
    }

    /// Syncs from a refreshed live config without clobbering unsaved local edits.
    pub fn sync_from_live(&mut self, live: &LimineZone1Config, installed_kernels: &[String]) {
        let was_clean = self.config == self.original && self.local_wallpaper_path.trim().is_empty();
        self.original = live.clone();
        if was_clean {
            self.config = live.clone();
        }
        self.reconcile_entry_order(installed_kernels);
        if was_clean {
            self.original.entry_order = self.config.entry_order.clone();
        }
    }

    /// Keeps `config.entry_order` synchronized with installed non-EAC kernels while preserving
    /// any user-defined ordering. Never marks a clean state dirty just because kernels were
    /// discovered for the first time.
    pub fn reconcile_entry_order(&mut self, installed_kernels: &[String]) {
        let filtered: Vec<String> = installed_kernels
            .iter()
            .filter(|k| !eac::is_eac_kernel_release(k))
            .cloned()
            .collect();
        if filtered.is_empty() {
            return;
        }
        let was_clean = self.config == self.original && self.local_wallpaper_path.trim().is_empty();
        let mut next: Vec<String> = self
            .config
            .entry_order
            .iter()
            .filter(|k| filtered.contains(k))
            .cloned()
            .collect();
        for k in &filtered {
            if !next.contains(k) {
                next.push(k.clone());
            }
        }
        self.config.entry_order = next;
        if was_clean {
            self.original.entry_order = self.config.entry_order.clone();
        }
    }

    /// Returns `true` when the user modified Zone 1 settings or picked a new local wallpaper.
    pub fn is_dirty(&self) -> bool {
        self.config != self.original || !self.local_wallpaper_path.trim().is_empty()
    }

    /// Discards all unsaved edits and restores the last synced live configuration.
    pub fn discard_changes(&mut self) {
        self.config = self.original.clone();
        self.local_wallpaper_path.clear();
        self.active_color_field = None;
        self.wallpaper_texture = None;
        self.wallpaper_loaded_key.clear();
        self.wallpaper_preview_note = None;
    }
}

/// Active step in the 4-step `systemd-boot` Guided Setup Wizard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SdbootWizardStep {
    /// Step 1: Read-only pre-check (UEFI, FAT32 ESP, Secure Boot + Setup Mode, dracut, Snapper, EAC).
    #[default]
    PreCheck,
    /// Step 2: Profile choice (Standard Mode 1 Shim+MOK vs EAC + NVIDIA All-in-One Mode 2 sbctl).
    ChooseProfile,
    /// Step 3: Deploy and test once via UEFI `BootNext`.
    TestOnce,
    /// Step 4: Confirm as default (keep Debian GRUB #2).
    ConfirmDefault,
}

impl SdbootWizardStep {
    /// Ordered list of all 4 `systemd-boot` wizard steps.
    pub const ALL: [SdbootWizardStep; 4] = [
        Self::PreCheck,
        Self::ChooseProfile,
        Self::TestOnce,
        Self::ConfirmDefault,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::PreCheck => "1. Pre-check",
            Self::ChooseProfile => "2. Profile",
            Self::TestOnce => "3. Test once",
            Self::ConfirmDefault => "4. Confirm default",
        }
    }
}

/// Persistent UI state for the 4-step `systemd-boot` Guided Setup Wizard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdbootWizardState {
    /// Current step in the 4-step stepper.
    pub step: SdbootWizardStep,
    /// Profile selected by the user in Step 2.
    pub selected_profile: SdBootProfile,
    /// Whether `/usr/bin/bootctl` is installed.
    pub bootctl_present: bool,
    /// Whether Debian shim-signed `systemd-bootx64.efi.signed` is installed.
    pub efi_signed_present: bool,
    /// Whether unsigned `systemd-bootx64.efi` is installed.
    pub efi_unsigned_present: bool,
    /// Whether CachyOS EAC signed `systemd-boot` payload is present on host.
    pub cachyos_eac_efi_present: bool,
    /// Whether `/opt/norse-apps/sbctl/bin/sbctl` or `/usr/bin/sbctl` is installed.
    pub sbctl_bin_present: bool,
    /// Whether `/usr/bin/snapper` and `/etc/snapper/configs/root` exist.
    pub snapper_present: bool,
    /// Observed UEFI `SetupMode` (`Some(true)` = Setup Mode, `Some(false)` = User Mode).
    pub setup_mode_active: Option<bool>,
}

impl Default for SdbootWizardState {
    fn default() -> Self {
        Self::probe_readonly()
    }
}

impl SdbootWizardState {
    /// Performs a fast, strictly read-only probe (0 `pkexec`) of local `systemd-boot` prerequisites.
    pub fn probe_readonly() -> Self {
        let bootctl_present = std::path::Path::new("/usr/bin/bootctl").is_file();
        let efi_signed_present =
            std::path::Path::new("/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed").is_file();
        let efi_unsigned_present =
            std::path::Path::new("/usr/lib/systemd/boot/efi/systemd-bootx64.efi").is_file();
        let cachyos_eac_efi_present =
            std::path::Path::new("/usr/lib/systemd/boot/efi/systemd-bootx64.efi.cachyos").is_file()
                || std::path::Path::new("/usr/share/norse-eac/systemd-bootx64.efi").is_file()
                || std::path::Path::new("/boot/efi/EFI/cachyos-eac/systemd-bootx64.efi").is_file();
        let sbctl_bin_present = std::path::Path::new(limine::SBCTL_BIN).is_file()
            || std::path::Path::new("/usr/bin/sbctl").is_file();
        let snapper_present = std::path::Path::new("/usr/bin/snapper").is_file()
            && std::path::Path::new("/etc/snapper/configs/root").is_file();
        let setup_mode_active = std::fs::read(helper_dispatch::SETUP_MODE_EFIVAR)
            .ok()
            .map(|bytes| limine::parse_setup_mode_efivar(&bytes));
        Self {
            step: SdbootWizardStep::PreCheck,
            selected_profile: SdBootProfile::StandardShim,
            bootctl_present,
            efi_signed_present,
            efi_unsigned_present,
            cachyos_eac_efi_present,
            sbctl_bin_present,
            snapper_present,
            setup_mode_active,
        }
    }

    /// Re-runs the read-only probe while preserving the current wizard step and profile choice.
    pub fn refresh_readonly(&mut self) {
        let fresh = Self::probe_readonly();
        self.bootctl_present = fresh.bootctl_present;
        self.efi_signed_present = fresh.efi_signed_present;
        self.efi_unsigned_present = fresh.efi_unsigned_present;
        self.cachyos_eac_efi_present = fresh.cachyos_eac_efi_present;
        self.sbctl_bin_present = fresh.sbctl_bin_present;
        self.snapper_present = fresh.snapper_present;
        self.setup_mode_active = fresh.setup_mode_active;
    }
}

/// Stateful result of the on-demand `Check ESP & Signatures` verification button.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SdbootCheckUiState {
    /// Not yet checked in this session.
    #[default]
    Idle,
    /// Waiting for probe or `pkexec debian-update-helper sdboot-check`.
    Checking,
    /// All ESP assets, `loader.conf`, and signatures verified.
    Ok(String),
    /// Missing asset, syntax error, or signature failure.
    Error(String),
}

/// Active Zone 1 sub-tab inside the `systemd-boot` Two-Zone Customizer card.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SdbootCustomizerTab {
    #[default]
    MenuBehavior,
    KernelParams,
    Snapshots,
}

/// Persistent UI state for the `systemd-boot` Two-Zone Customizer & monochrome UEFI preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdbootCustomizerState {
    /// Editable Zone 1 + Zone 2 draft config.
    pub config: SdBootConfig,
    /// Last synced live config from `/etc/default/norse-sdboot`.
    pub original: SdBootConfig,
    /// Active Zone 1 settings sub-tab.
    pub active_tab: SdbootCustomizerTab,
    /// Highlighted row in the live monochrome UEFI console preview.
    pub preview_selected_idx: usize,
    /// Stateful `Check ESP & Signatures` verification result.
    pub check_state: SdbootCheckUiState,
    /// Active drag index for Zone 2 drag-and-drop entry reordering.
    drag_source_idx: Option<usize>,
}

impl Default for SdbootCustomizerState {
    fn default() -> Self {
        Self::from_config(SdBootConfig::default())
    }
}

impl SdbootCustomizerState {
    /// Initializes customizer draft state from a live [`SdBootConfig`].
    pub fn from_config(cfg: SdBootConfig) -> Self {
        Self {
            original: cfg.clone(),
            config: cfg,
            active_tab: SdbootCustomizerTab::MenuBehavior,
            preview_selected_idx: 0,
            check_state: SdbootCheckUiState::Idle,
            drag_source_idx: None,
        }
    }

    /// Syncs from a refreshed live config without clobbering unsaved local edits.
    pub fn sync_from_live(&mut self, live: &SdBootConfig, installed_kernels: &[String]) {
        let was_clean = self.config == self.original;
        self.original = live.clone();
        if was_clean {
            self.config = live.clone();
        }
        self.reconcile_entry_order(installed_kernels);
        if was_clean {
            self.original.entry_order = self.config.entry_order.clone();
        }
    }

    /// Keeps `config.entry_order` synchronized with installed kernels (including EAC if present)
    /// while preserving any user-defined ordering. Never marks a clean state dirty.
    pub fn reconcile_entry_order(&mut self, installed_kernels: &[String]) {
        if installed_kernels.is_empty() {
            return;
        }
        let was_clean = self.config == self.original;
        let mut next: Vec<String> = self
            .config
            .entry_order
            .iter()
            .filter(|k| installed_kernels.contains(k))
            .cloned()
            .collect();
        for k in installed_kernels {
            if !next.contains(k) {
                next.push(k.clone());
            }
        }
        self.config.entry_order = next;
        if was_clean {
            self.original.entry_order = self.config.entry_order.clone();
        }
    }

    /// Returns `true` when the user modified `systemd-boot` settings or Zone 2 order.
    pub fn is_dirty(&self) -> bool {
        self.config != self.original
    }

    /// Discards all unsaved edits and restores the last synced live configuration.
    pub fn discard_changes(&mut self) {
        self.config = self.original.clone();
    }
}

/// Active step in the 4-step `rEFInd` Guided Setup Wizard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RefindWizardStep {
    /// Step 1: Read-only pre-check (UEFI, FAT32 ESP, Debian `refind` pkg, Secure Boot/`sbctl`, Btrfs driver, GRUB fallback).
    #[default]
    PreCheck,
    /// Step 2: Exact isolated `EFI/refind/` + `norse-refind.conf` drop-in & EAC hygiene plan preview.
    Plan,
    /// Step 3: Deploy and test once via UEFI `BootNext`.
    TestOnce,
    /// Step 4: Confirm as default (keep Debian GRUB #2).
    ConfirmDefault,
}

impl RefindWizardStep {
    /// Ordered list of all 4 `rEFInd` wizard steps.
    pub const ALL: [RefindWizardStep; 4] = [
        Self::PreCheck,
        Self::Plan,
        Self::TestOnce,
        Self::ConfirmDefault,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::PreCheck => "1. Pre-check",
            Self::Plan => "2. Plan",
            Self::TestOnce => "3. Test once (BootNext)",
            Self::ConfirmDefault => "4. Confirm default",
        }
    }
}

/// Persistent UI state for the 4-step `rEFInd` Guided Setup Wizard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefindWizardState {
    /// Current step in the 4-step stepper.
    pub step: RefindWizardStep,
    /// Whether Debian's `refind` package binaries (`/usr/sbin/refind-install` or `/usr/share/refind/...`) exist.
    pub refind_pkg_present: bool,
    /// Whether the packaged `btrfs_x64.efi` driver is available under `/usr/share/refind/`.
    pub btrfs_driver_src_present: bool,
    /// Whether `/opt/norse-apps/sbctl/bin/sbctl` or `/usr/bin/sbctl` is installed.
    pub sbctl_bin_present: bool,
    /// Observed UEFI `SetupMode` (`Some(true)` = Setup Mode, `Some(false)` = User Mode).
    pub setup_mode_active: Option<bool>,
}

impl Default for RefindWizardState {
    fn default() -> Self {
        Self::probe_readonly()
    }
}

impl RefindWizardState {
    /// Performs a fast, strictly read-only probe (0 `pkexec`) of local `rEFInd` prerequisites.
    pub fn probe_readonly() -> Self {
        let refind_pkg_present = std::path::Path::new("/usr/sbin/refind-install").is_file()
            || std::path::Path::new("/usr/share/refind/refind/refind_x64.efi").is_file();
        let btrfs_driver_src_present =
            std::path::Path::new("/usr/share/refind/refind/drivers_x64/btrfs_x64.efi").is_file();
        let sbctl_bin_present = std::path::Path::new(limine::SBCTL_BIN).is_file()
            || std::path::Path::new("/usr/bin/sbctl").is_file();
        let setup_mode_active = std::fs::read(helper_dispatch::SETUP_MODE_EFIVAR)
            .ok()
            .map(|bytes| limine::parse_setup_mode_efivar(&bytes));
        Self {
            step: RefindWizardStep::PreCheck,
            refind_pkg_present,
            btrfs_driver_src_present,
            sbctl_bin_present,
            setup_mode_active,
        }
    }

    /// Re-runs the read-only probe while preserving the current wizard step.
    pub fn refresh_readonly(&mut self) {
        let fresh = Self::probe_readonly();
        self.refind_pkg_present = fresh.refind_pkg_present;
        self.btrfs_driver_src_present = fresh.btrfs_driver_src_present;
        self.sbctl_bin_present = fresh.sbctl_bin_present;
        self.setup_mode_active = fresh.setup_mode_active;
    }
}

/// Stateful result of the on-demand `Check rEFInd & Signatures` verification button.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RefindCheckUiState {
    /// Not yet checked in this session.
    #[default]
    Idle,
    /// Waiting for read-only probe or `pkexec debian-update-helper refind-check`.
    Checking,
    /// All rEFInd ESP assets, Btrfs driver, EAC hygiene, and signatures verified.
    Ok(String),
    /// Missing asset, syntax error, or signature failure.
    Error(String),
}

/// Active Zone 1 sub-tab inside the `rEFInd` Two-Zone Customizer card.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RefindCustomizerTab {
    #[default]
    AppearanceAndScan,
    KernelParams,
    EacAndDrivers,
}

/// Persistent UI state for the `rEFInd` Two-Zone Customizer & graphical menu preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefindCustomizerState {
    /// Editable Zone 1 + Zone 2 draft config.
    pub config: RefindConfig,
    /// Last synced live config from `/etc/default/norse-refind`.
    pub original: RefindConfig,
    /// Active Zone 1 settings sub-tab.
    pub active_tab: RefindCustomizerTab,
    /// Highlighted OS tile in the live graphical rEFInd preview.
    pub preview_selected_idx: usize,
    /// Stateful `Check rEFInd & Signatures` verification result.
    pub check_state: RefindCheckUiState,
    /// Active drag index for Zone 2 drag-and-drop entry reordering.
    drag_source_idx: Option<usize>,
}

impl Default for RefindCustomizerState {
    fn default() -> Self {
        Self::from_config(RefindConfig::default())
    }
}

impl RefindCustomizerState {
    /// Initializes customizer draft state from a live [`RefindConfig`].
    pub fn from_config(cfg: RefindConfig) -> Self {
        Self {
            original: cfg.clone(),
            config: cfg,
            active_tab: RefindCustomizerTab::AppearanceAndScan,
            preview_selected_idx: 0,
            check_state: RefindCheckUiState::Idle,
            drag_source_idx: None,
        }
    }

    /// Syncs from a refreshed live config without clobbering unsaved local edits.
    pub fn sync_from_live(&mut self, live: &RefindConfig, installed_non_eac_kernels: &[String]) {
        let was_clean = self.config == self.original;
        self.original = live.clone();
        if was_clean {
            self.config = live.clone();
        }
        self.reconcile_entry_order(installed_non_eac_kernels);
        if was_clean {
            self.original.entry_order = self.config.entry_order.clone();
        }
    }

    /// Keeps `config.entry_order` synchronized with installed non-EAC kernels while preserving
    /// any user-defined ordering. Never marks a clean state dirty.
    pub fn reconcile_entry_order(&mut self, installed_non_eac_kernels: &[String]) {
        let filtered: Vec<String> = installed_non_eac_kernels
            .iter()
            .filter(|k| !k.to_ascii_lowercase().contains("cachyos-eac"))
            .cloned()
            .collect();
        if filtered.is_empty() {
            return;
        }
        let was_clean = self.config == self.original;
        let mut next: Vec<String> = self
            .config
            .entry_order
            .iter()
            .filter(|k| filtered.contains(k))
            .cloned()
            .collect();
        for k in &filtered {
            if !next.contains(k) {
                next.push(k.clone());
            }
        }
        self.config.entry_order = next;
        if was_clean {
            self.original.entry_order = self.config.entry_order.clone();
        }
    }

    /// Returns `true` when the user modified `rEFInd` settings or Zone 2 order.
    pub fn is_dirty(&self) -> bool {
        self.config != self.original
    }

    /// Discards all unsaved edits and restores the last synced live configuration.
    pub fn discard_changes(&mut self) {
        self.config = self.original.clone();
    }
}

/// Privileged-helper intent returned by [`show_bootloader_view`] and
/// [`show_bootloader_view_with_cmdline`].
///
/// Callers must route every mutating variant through the bounded privileged helper
/// verbs (`LimineDeploy`, `LimineCommit`, `LimineRollbackGrub`, `LimineSnapperSync`,
/// `LimineSbctlSetup`, `LimineCheckHash`, `LimineApplyConfig`, `GrubUpdateCmdline`) and never
/// bypass helper gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootloaderViewAction {
    /// No action triggered this frame.
    None,
    /// User requested a fresh read-only bootloader and ESP inspection.
    Refresh,
    /// User requested opening the read-only diagnostic permissions dialog (e.g. to inspect 0700 ESP).
    ConfigureReadonlyProbes,
    /// User requested downloading, SHA-256 verifying, and installing `norse-limine-bin` (Limine 12.11.3).
    InstallLimineBinary,
    /// User requested deploying Limine and testing it once via UEFI `BootNext`.
    DeployLimineTestOnce,
    /// User requested making Limine the persistent default boot entry.
    DeployLiminePermanent,
    /// User requested syncing `limine.conf` and kernel/initrd assets (`Limine Update`).
    SyncLimine,
    /// User requested rolling UEFI boot order back to Debian GRUB.
    RollbackToGrub,
    /// User requested syncing Snapper snapshot boot entries into Limine.
    SyncSnapper,
    /// User explicitly requested Mode 2 `sbctl` setup (Setup Mode + `--microsoft`).
    SetupSbctl,
    /// User requested on-demand authenticated BLAKE2b hash & EFI enrollment verification.
    CheckLimineBlake2b,
    /// User pressed `Apply` in the Limine Two-Zone Customizer.
    ApplyLimineZone1 {
        config: LimineZone1Config,
        local_wallpaper_path: Option<String>,
    },
    /// User requested saving validated `GRUB_CMDLINE_LINUX_DEFAULT` parameters via
    /// `grub-update-cmdline`.
    SaveGrubCmdline(String),
    /// User requested one-time UEFI `BootNext` reboot into CachyOS EAC Linux v2 mode.
    EacBootNextReboot,
    /// User requested syncing/repairing the GRUB EAC `BootNext` menu entry (`bootnext-eac.efi` on
    /// GRUB < 2.16 or native `efibootnext` on GRUB 2.16+) without reinstalling EAC.
    SyncGrubEacBootnext,
    /// User requested removing isolated CachyOS EAC ESP files, hook, and UEFI entry.
    EacRollback,
    /// User requested deploying unified `systemd-boot` and testing once via UEFI `BootNext`.
    DeploySdbootTestOnce { profile: SdBootProfile },
    /// User requested making unified `systemd-boot` the persistent default boot entry.
    DeploySdbootPermanent { profile: SdBootProfile },
    /// User pressed `Apply` in the `systemd-boot` Two-Zone Customizer.
    ApplySdbootConfig { config: SdBootConfig },
    /// User requested syncing Snapper snapshot BLS entries into `systemd-boot`.
    SyncSdbootSnapper { depth: u8 },
    /// User requested on-demand `Check ESP & Signatures` verification (`sdboot-check`).
    CheckSdboot,
    /// User clicked the optional 1-click `Install dracut` offer in the `systemd-boot` wizard.
    InstallDracutOptional,
    /// User requested rolling UEFI boot order back from `systemd-boot` to Debian GRUB.
    RollbackSdbootToGrub,
    /// User requested deploying `rEFInd` and testing once via UEFI `BootNext`.
    DeployRefindTestOnce,
    /// User requested making `rEFInd` the persistent default boot entry (keep GRUB #2).
    DeployRefindPermanent,
    /// User pressed `Apply` in the `rEFInd` Two-Zone Customizer.
    ApplyRefindConfig { config: RefindConfig },
    /// User requested on-demand `Check rEFInd & Signatures` verification (`refind-check`).
    CheckRefind,
    /// User requested rolling UEFI boot order back from `rEFInd` to Debian GRUB.
    RollbackRefindToGrub,
}

fn details_open(ui: &Ui, id: Id) -> bool {
    ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
}

fn toggle_details(ui: &Ui, id: Id, current: bool) {
    ui.data_mut(|d| d.insert_temp(id, !current));
}

fn effective_esp_sizes(model: &BootloaderOverviewModel) -> (Option<u64>, Option<u64>) {
    match &model.esp {
        EspProbe::Present(info) => (
            model.esp_total_mb.or(info.total_mb),
            model.esp_free_mb.or(info.free_mb),
        ),
        EspProbe::Absent | EspProbe::CannotLook(_) => (model.esp_total_mb, model.esp_free_mb),
    }
}

fn effective_capacity_tier(
    model: &BootloaderOverviewModel,
    total_mb: Option<u64>,
) -> Option<EspCapacityTier> {
    if let EspProbe::Present(info) = &model.esp
        && let Some(tier) = info.capacity_tier
    {
        return Some(tier);
    }
    total_mb.map(classify_esp_capacity)
}

fn esp_blocks_deploy(
    model: &BootloaderOverviewModel,
    total_mb: Option<u64>,
    tier: Option<EspCapacityTier>,
) -> bool {
    match &model.esp {
        EspProbe::Absent | EspProbe::CannotLook(_) => true,
        EspProbe::Present(_) => {
            tier == Some(EspCapacityTier::RefuseUnder256MiB) || total_mb.is_some_and(|mb| mb < 256)
        }
    }
}

fn signer_badge(mode: SignerMode) -> (&'static str, Tone, Option<Icon>) {
    match mode {
        SignerMode::ShimMok => (
            "Mode 1: Debian shim + MOK (Recommended)",
            Tone::Ok,
            Some(Icon::Shield),
        ),
        SignerMode::Sbctl => ("Mode 2: sbctl custom keys", Tone::Warn, Some(Icon::Shield)),
        SignerMode::Unsigned => ("Secure Boot off (unsigned)", Tone::Neutral, None),
    }
}

fn esp_tier_badge(
    esp: &EspProbe,
    tier: Option<EspCapacityTier>,
) -> (&'static str, Tone, Option<Icon>) {
    match esp {
        EspProbe::Absent => ("ESP absent", Tone::Bad, Some(Icon::Bug)),
        EspProbe::CannotLook(_) => ("ESP unreadable", Tone::Warn, Some(Icon::Lock)),
        EspProbe::Present(_) => match tier {
            Some(EspCapacityTier::RefuseUnder256MiB) => {
                ("ESP < 256 MiB (refused)", Tone::Bad, Some(Icon::Bug))
            }
            Some(EspCapacityTier::Tight256To511MiB) => {
                ("ESP tight (256-511 MiB)", Tone::Warn, None)
            }
            Some(EspCapacityTier::Standard512To1023MiB) => {
                ("ESP standard (512-1023 MiB)", Tone::Ok, Some(Icon::Check))
            }
            Some(EspCapacityTier::Optimal1GiBPlus) => {
                ("ESP optimal (1 GiB+)", Tone::Ok, Some(Icon::Check))
            }
            None => ("ESP size unknown", Tone::Neutral, None),
        },
    }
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

fn preset_help_spec(preset: grub::CmdlinePresetId) -> HelpCardSpec {
    let category = match preset {
        grub::CmdlinePresetId::QuietSplash => "Startup",
        grub::CmdlinePresetId::NvidiaModeset | grub::CmdlinePresetId::AmdOverdrive => "GPU",
        grub::CmdlinePresetId::NoWatchdog | grub::CmdlinePresetId::IommuPt => "System",
        grub::CmdlinePresetId::DisableUsbAutosuspend => "USB",
        grub::CmdlinePresetId::ZswapZstd => "Memory",
        grub::CmdlinePresetId::SplitLockRelax => "Gaming",
    };
    let tokens = preset.tokens().join(" ");
    HelpCardSpec {
        title: preset.label().to_owned(),
        plain_summary: preset.summary().to_owned(),
        badges: vec!["Boot option".to_owned(), category.to_owned()],
        tech_detail: Some(format!(
            "Adds kernel parameter(s): {tokens}. Written to {}.",
            grub::CMDLINE_DROP_IN_PATH
        )),
        related_command: Some("cat /proc/cmdline".to_owned()),
    }
}

/// Renders the read-only Bootloader (GRUB + Limine) and Snapper overview view with a
/// transient GRUB `CMDLINE` editor state initialized from `model.grub_cmdline_default`.
pub fn show_bootloader_view(ui: &mut Ui, model: &BootloaderOverviewModel) -> BootloaderViewAction {
    let mut cmdline = GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default);
    show_bootloader_view_with_cmdline(ui, model, &mut cmdline)
}

/// Renders the Bootloader (GRUB + Limine) overview and persistent GRUB `CMDLINE` editor view.
pub fn show_bootloader_view_with_cmdline(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    cmdline: &mut GrubCmdlineEditorState,
) -> BootloaderViewAction {
    let i18n = I18n::new("en");
    let wizard_id = Id::unique("doctor-bootloader-limine-wizard-state");
    let mut wizard = ui
        .data(|d| d.get_temp::<LimineWizardState>(wizard_id))
        .unwrap_or_default();
    let action = show_bootloader_view_with_wizard(ui, model, cmdline, &mut wizard, &i18n);
    ui.data_mut(|d| d.insert_temp(wizard_id, wizard));
    action
}

/// Renders the Bootloader (GRUB + Limine) overview, 4-step Guided Wizard (*Veileder*),
/// Limine Two-Zone Customizer, GRUB `CMDLINE` editor, and EAC Linux v2 card.
pub fn show_bootloader_view_with_wizard(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    cmdline: &mut GrubCmdlineEditorState,
    wizard: &mut LimineWizardState,
    i18n: &I18n,
) -> BootloaderViewAction {
    let customizer_id = Id::unique("doctor-bootloader-limine-customizer-state");
    let mut customizer = ui
        .data(|d| d.get_temp::<LimineCustomizerState>(customizer_id))
        .unwrap_or_else(|| {
            let mut st = LimineCustomizerState::from_config(model.limine_zone1.clone());
            st.reconcile_entry_order(&model.installed_non_eac_kernels);
            st
        });
    let action = show_bootloader_view_full(ui, model, cmdline, wizard, &mut customizer, i18n);
    ui.data_mut(|d| d.insert_temp(customizer_id, customizer));
    action
}

/// Renders the full Bootloader view with persistent [`LimineCustomizerState`].
pub fn show_bootloader_view_full(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    cmdline: &mut GrubCmdlineEditorState,
    wizard: &mut LimineWizardState,
    customizer: &mut LimineCustomizerState,
    i18n: &I18n,
) -> BootloaderViewAction {
    let sd_wiz_id = Id::unique("doctor-bootloader-sdboot-wizard-state");
    let sd_cust_id = Id::unique("doctor-bootloader-sdboot-customizer-state");
    let mut sdboot_wizard = ui
        .data(|d| d.get_temp::<SdbootWizardState>(sd_wiz_id))
        .unwrap_or_else(|| {
            let mut w = SdbootWizardState::probe_readonly();
            w.selected_profile = model.sdboot_profile;
            w
        });
    let mut sdboot_customizer = ui
        .data(|d| d.get_temp::<SdbootCustomizerState>(sd_cust_id))
        .unwrap_or_else(|| {
            let mut st = SdbootCustomizerState::from_config(model.sdboot_config.clone());
            st.reconcile_entry_order(&model.sdboot_installed_kernels);
            st
        });
    let action = show_bootloader_view_all(
        ui,
        model,
        cmdline,
        wizard,
        customizer,
        &mut sdboot_wizard,
        &mut sdboot_customizer,
        i18n,
    );
    ui.data_mut(|d| {
        d.insert_temp(sd_wiz_id, sdboot_wizard);
        d.insert_temp(sd_cust_id, sdboot_customizer);
    });
    action
}

/// Renders the full Bootloader view with persistent GRUB, Limine, and `systemd-boot` UI state
/// (uses transient egui temp state for `rEFInd`).
#[allow(clippy::too_many_arguments)]
pub fn show_bootloader_view_all(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    cmdline: &mut GrubCmdlineEditorState,
    wizard: &mut LimineWizardState,
    customizer: &mut LimineCustomizerState,
    sdboot_wizard: &mut SdbootWizardState,
    sdboot_customizer: &mut SdbootCustomizerState,
    i18n: &I18n,
) -> BootloaderViewAction {
    let rf_wiz_id = Id::unique("doctor-bootloader-refind-wizard-state");
    let rf_cust_id = Id::unique("doctor-bootloader-refind-customizer-state");
    let mut refind_wizard = ui
        .data(|d| d.get_temp::<RefindWizardState>(rf_wiz_id))
        .unwrap_or_default();
    let mut refind_customizer = ui
        .data(|d| d.get_temp::<RefindCustomizerState>(rf_cust_id))
        .unwrap_or_else(|| {
            let mut st = RefindCustomizerState::from_config(model.refind_config.clone());
            st.reconcile_entry_order(&model.refind_installed_kernels);
            st
        });
    let action = show_bootloader_view_all_tabs(
        ui,
        model,
        cmdline,
        wizard,
        customizer,
        sdboot_wizard,
        sdboot_customizer,
        &mut refind_wizard,
        &mut refind_customizer,
        i18n,
    );
    ui.data_mut(|d| {
        d.insert_temp(rf_wiz_id, refind_wizard);
        d.insert_temp(rf_cust_id, refind_customizer);
    });
    action
}

/// Renders the full Bootloader view with persistent GRUB, Limine, `systemd-boot`, and `rEFInd` UI state.
#[allow(clippy::too_many_arguments)]
pub fn show_bootloader_view_all_tabs(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    cmdline: &mut GrubCmdlineEditorState,
    wizard: &mut LimineWizardState,
    customizer: &mut LimineCustomizerState,
    sdboot_wizard: &mut SdbootWizardState,
    sdboot_customizer: &mut SdbootCustomizerState,
    refind_wizard: &mut RefindWizardState,
    refind_customizer: &mut RefindCustomizerState,
    i18n: &I18n,
) -> BootloaderViewAction {
    show_bootloader_view_all_tabs_with_profile(
        ui,
        model,
        cmdline,
        wizard,
        customizer,
        sdboot_wizard,
        sdboot_customizer,
        refind_wizard,
        refind_customizer,
        i18n,
        None,
    )
}

fn bootloader_shield_block(verdict: Option<&ShieldVerdict>) -> Option<(&str, Option<&str>)> {
    match verdict? {
        ShieldVerdict::HardBlock {
            reason,
            recommended_alternative,
            ..
        } => Some((reason.as_str(), *recommended_alternative)),
        ShieldVerdict::Hide { reason } => Some((reason.as_str(), None)),
        _ => None,
    }
}

fn show_bootloader_lock_notice(
    ui: &mut Ui,
    title: &str,
    reason: &str,
    alt: Option<&str>,
    t: &Tokens,
) {
    widgets::notice(ui, Tone::Info, Icon::Lock, |ui| {
        ui.spacing_mut().item_spacing.y = space::XS;
        widgets::label(ui, title, Txt::Title, t.text);
        widgets::label(ui, reason, Txt::Body, t.text_muted);
        if let Some(alt_text) = alt {
            widgets::label(ui, alt_text, Txt::Small, t.text_muted);
        }
    });
}

/// Renders the full Bootloader view with [`DistroProfile`] RustGuard gating.
#[allow(clippy::too_many_arguments)]
pub fn show_bootloader_view_all_tabs_with_profile(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    cmdline: &mut GrubCmdlineEditorState,
    wizard: &mut LimineWizardState,
    customizer: &mut LimineCustomizerState,
    sdboot_wizard: &mut SdbootWizardState,
    sdboot_customizer: &mut SdbootCustomizerState,
    refind_wizard: &mut RefindWizardState,
    refind_customizer: &mut RefindCustomizerState,
    i18n: &I18n,
    profile: Option<&DistroProfile>,
) -> BootloaderViewAction {
    let t = theme::tokens_of(ui);
    let mut action = BootloaderViewAction::None;

    ui.spacing_mut().item_spacing.y = space::LG;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = space::MD;
        widgets::label_line(
            ui,
            i18n.get(Key::GUI_DOCTOR_TAB_BOOTLOADER),
            Txt::Title,
            t.text,
        );
        let refresh = widgets::button(
            ui,
            i18n.get(Key::GUI_COMMON_REFRESH),
            Some(Icon::Restart),
            Kind::Ghost,
            Size::Small,
        );
        help_card::attach(
            &refresh,
            &help_spec(
                "Refresh bootloader status",
                "Re-reads your EFI partition, GRUB entries, Limine status, systemd-boot status, and snapshot settings without changing anything.",
                &[
                    i18n.get(Key::GUI_DOCTOR_TAB_BOOTLOADER),
                    i18n.get(Key::GUI_COMMON_READ_ONLY),
                ],
                Some("Inspects /boot/efi, /etc/default/grub, /etc/default/grub.d/, /EFI/limine/, and /loader/loader.conf."),
                Some("efibootmgr -v"),
            ),
        );
        if refresh.clicked() {
            action = BootloaderViewAction::Refresh;
        }
    });

    // Dedicated top-level bootloader tabs — GRUB, Limine, systemd-boot, and rEFInd never mix.
    let tab_id = Id::unique("doctor-bootloader-active-tab");
    let default_tab = if model.refind_active {
        BootloaderTab::Refind
    } else if model.sdboot_active {
        BootloaderTab::SystemdBoot
    } else if model.limine_deployed {
        BootloaderTab::Limine
    } else {
        BootloaderTab::Grub
    };
    let mut active_tab = ui
        .data(|d| d.get_temp::<BootloaderTab>(tab_id))
        .unwrap_or(default_tab);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = space::SM;
        for tab in BootloaderTab::ALL {
            let selected = active_tab == tab;
            let kind = if selected { Kind::Normal } else { Kind::Ghost };
            let active_marker = match tab {
                BootloaderTab::Grub => {
                    model.grub_present
                        && !model.limine_enabled
                        && !model.sdboot_active
                        && !model.refind_active
                }
                BootloaderTab::Limine => model.limine_enabled,
                BootloaderTab::SystemdBoot => model.sdboot_active,
                BootloaderTab::Refind => model.refind_active,
            };
            let icon = if active_marker {
                Some(Icon::Check)
            } else {
                None
            };
            if widgets::button(ui, tab.label(), icon, kind, Size::Small).clicked() {
                active_tab = tab;
            }
        }
    });
    ui.data_mut(|d| d.insert_temp(tab_id, active_tab));

    let overlay_locked = model.overlay_lock.is_locked();
    if overlay_locked {
        widgets::notice(ui, Tone::Bad, Icon::Lock, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(
                ui,
                i18n.get(Key::GUI_BL_OVERLAY_LOCK_TITLE),
                Txt::Title,
                t.text,
            );
            if let Some(reason) = model.overlay_lock.reason() {
                widgets::label(ui, reason, Txt::Body, t.text);
            }
            widgets::label(
                ui,
                i18n.get(Key::GUI_BL_OVERLAY_LOCK_SUB),
                Txt::Small,
                t.text_muted,
            );
        });
    }

    let (total_mb, free_mb) = effective_esp_sizes(model);
    let tier = effective_capacity_tier(model, total_mb);
    let esp_refused = esp_blocks_deploy(model, total_mb, tier);

    let can_write = !overlay_locked;
    let can_deploy_or_sync = can_write && !esp_refused;
    let can_rollback = can_write && model.limine_enabled;

    let grub_verdict = profile.map(shield::evaluate_shield::<GrubConfigAndHookWrite>);
    let limine_verdict = profile.map(shield::evaluate_shield::<LimineEspAndHookWrite>);
    let sdboot_verdict = profile.map(shield::evaluate_shield::<SdbootEspAndHookWrite>);
    let refind_verdict = profile.map(shield::evaluate_shield::<RefindEspAndHookWrite>);
    let eac_verdict = profile.map(|p| {
        if p.init.is_systemd() {
            shield::evaluate_shield::<EacSystemdSetupWrite>(p)
        } else {
            shield::evaluate_shield::<EacNonSystemdAdapterWrite>(p)
        }
    });

    let grub_blocked = bootloader_shield_block(grub_verdict.as_ref());
    let limine_blocked = bootloader_shield_block(limine_verdict.as_ref());
    let sdboot_blocked = bootloader_shield_block(sdboot_verdict.as_ref());
    let refind_blocked = bootloader_shield_block(refind_verdict.as_ref());
    let eac_blocked = bootloader_shield_block(eac_verdict.as_ref());
    let is_non_debian = profile.is_some_and(|p| !p.kind.is_pure_debian());

    match active_tab {
        BootloaderTab::Grub => {
            if let Some((reason, alt)) = grub_blocked {
                show_bootloader_lock_notice(
                    ui,
                    "GRUB writes locked by RustGuard",
                    reason,
                    alt,
                    &t,
                );
            }
            if let Some(grub_status_action) = show_grub_status_card(
                ui,
                model,
                total_mb,
                free_mb,
                tier,
                can_rollback && limine_blocked.is_none(),
                profile,
                &t,
            ) {
                action = grub_status_action;
            }

            show_grub_cmdline_card(ui, model, cmdline, &t);

            let running_eac_kernel = kernel::running(&SysRoot::real())
                .is_some_and(|k| eac::is_eac_kernel_release(&k.release));
            if let Some(eac_action) = show_eac_card(
                ui,
                model,
                overlay_locked,
                eac_blocked.map(|(r, _)| r),
                is_non_debian,
                running_eac_kernel,
                &t,
            ) {
                action = eac_action;
            }

            let grub_dirty = cmdline.is_dirty();
            if grub_dirty {
                ui.add_space(76.0);
            }
            let validation = grub::parse_and_validate_cmdline(&cmdline.draft);
            let validated_save = validation.as_ref().ok().map(|tokens| tokens.join(" "));
            let can_save_grub = !overlay_locked
                && grub_blocked.is_none()
                && cmdline.draft.trim() != cmdline.original.trim()
                && validated_save.is_some();
            match widgets::floating_apply_bar(
                ui.ctx(),
                Id::unique("grub-floating-apply-bar"),
                grub_dirty,
                "Unsaved GRUB changes",
                "Apply",
                can_save_grub,
            ) {
                FloatingApplyAction::None => {}
                FloatingApplyAction::Discard => {
                    cmdline.draft = cmdline.original.clone();
                }
                FloatingApplyAction::Apply => {
                    if let Some(normalized) = validated_save {
                        action = BootloaderViewAction::SaveGrubCmdline(normalized);
                    }
                }
            }
        }
        BootloaderTab::Limine => {
            let limine_can_write = can_write && limine_blocked.is_none();
            let limine_can_deploy_or_sync = can_deploy_or_sync && limine_blocked.is_none();
            let limine_can_rollback = can_rollback && limine_blocked.is_none();
            if let Some((reason, alt)) = limine_blocked {
                show_bootloader_lock_notice(
                    ui,
                    "Limine deployment locked by RustGuard",
                    reason,
                    alt,
                    &t,
                );
            }
            if !model.shadowing_menus.is_empty() {
                widgets::notice(ui, Tone::Warn, Icon::Bug, |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(
                        ui,
                        "Shadowing limine.conf files detected",
                        Txt::Title,
                        t.text,
                    );
                    widgets::label(
                        ui,
                        format!(
                            "Conflicting stray limine.conf file(s) found on the ESP: {}. Remove or relocate them before syncing /EFI/limine/limine.conf.",
                            model.shadowing_menus.join(", ")
                        ),
                        Txt::Body,
                        t.text,
                    );
                });
            }

            let details_id = Id::unique("doctor-bootloader-details");
            let open = details_open(ui, details_id);

            let tile_tone = if overlay_locked || esp_refused {
                Tone::Bad
            } else if !model.shadowing_menus.is_empty()
                || tier == Some(EspCapacityTier::Tight256To511MiB)
            {
                Tone::Warn
            } else if model.limine_enabled || model.grub_present {
                Tone::Ok
            } else {
                Tone::Neutral
            };

            widgets::card(ui, widgets::pad(), radius::LG, |ui| {
                ui.spacing_mut().item_spacing.y = space::MD;

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = space::LG;
                    widgets::tile(ui, Icon::Disk, tile_tone, true, size::TILE);

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        let details_btn = widgets::expander(ui, crate::tr(ui, Key::GUI_COMMON_DETAILS), open);
                        help_card::attach(
                            &details_btn,
                            &help_spec(
                                "Limine technical details",
                                "Shows Snapper snapshot policy, initramfs generator status, permanent Limine default option, and advanced Secure Boot Mode 2 setup.",
                                &["Limine", "Advanced"],
                                Some("Displays dracut/initramfs-tools detection and dual-loader verification summary."),
                                Some("efibootmgr -v"),
                            ),
                        );
                        if details_btn.clicked() {
                            toggle_details(ui, details_id, open);
                        }

                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = space::SM;
                                widgets::label(ui, "Limine bootloader", Txt::Title, t.text);
                                widgets::badge(
                                    ui,
                                    "Experimental (code reviewed)",
                                    Tone::Neutral,
                                    None,
                                );
                            });
                            widgets::label(
                                ui,
                                "Isolated in /EFI/limine with BLAKE2b-512 verification. Debian GRUB in /EFI/debian and /boot/grub always stays untouched as fallback.",
                                Txt::Body,
                                t.text_muted,
                            );
                            widgets::label(
                                ui,
                                "Code reviewed - not yet verified on bare-metal hardware.",
                                Txt::Small,
                                t.text_muted,
                            );

                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = space::SM;
                                if model.limine_enabled {
                                    widgets::badge(
                                        ui,
                                        "Limine enabled",
                                        Tone::Ok,
                                        Some(Icon::Check),
                                    );
                                } else if model.limine_deployed {
                                    widgets::badge(ui, "Limine deployed", Tone::Info, None);
                                } else {
                                    widgets::badge(ui, "Limine not deployed", Tone::Neutral, None);
                                }

                                let (signer_label, signer_tone, signer_icon) =
                                    signer_badge(model.signer_mode);
                                widgets::badge(ui, signer_label, signer_tone, signer_icon);

                                if model.secure_boot_enabled {
                                    widgets::badge(
                                        ui,
                                        "Secure Boot on",
                                        Tone::Info,
                                        Some(Icon::Shield),
                                    );
                                } else {
                                    widgets::badge(ui, "Secure Boot off", Tone::Neutral, None);
                                }
                                if model.mok_enrolled {
                                    widgets::badge(
                                        ui,
                                        "MOK enrolled",
                                        Tone::Ok,
                                        Some(Icon::Check),
                                    );
                                }

                                let (tier_label, tier_tone, tier_icon) =
                                    esp_tier_badge(&model.esp, tier);
                                widgets::badge(ui, tier_label, tier_tone, tier_icon);
                            });
                        });
                    });
                });

                if show_esp_section(ui, model, total_mb, free_mb, tier, &t) {
                    action = BootloaderViewAction::ConfigureReadonlyProbes;
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;

                    ui.add_enabled_ui(limine_can_deploy_or_sync, |ui| {
                        let btn = widgets::button(
                            ui,
                            "Test Limine once (BootNext)",
                            Some(Icon::Restart),
                            Kind::Primary,
                            Size::Small,
                        );
                        help_card::attach(
                            &btn,
                            &help_spec(
                                "Test Limine once (BootNext)",
                                "Installs Limine alongside GRUB and boots into it for your next restart only. If anything goes wrong, restarting again returns to GRUB automatically.",
                                &["Limine", "Safe test"],
                                Some("Deploys /EFI/limine/ and sets a one-shot UEFI BootNext entry without modifying Debian GRUB."),
                                Some("efibootmgr -v"),
                            ),
                        );
                        if btn.clicked() {
                            action = BootloaderViewAction::DeployLimineTestOnce;
                        }
                    });

                    ui.add_enabled_ui(limine_can_deploy_or_sync, |ui| {
                        let btn = widgets::button(
                            ui,
                            "Sync Limine menu",
                            Some(Icon::Layers),
                            Kind::Normal,
                            Size::Small,
                        );
                        help_card::attach(
                            &btn,
                            &help_spec(
                                "Sync Limine menu",
                                "Updates Limine's boot menu with your latest installed Debian kernels and verifies file integrity hashes.",
                                &["Limine", "Sync"],
                                Some("Synchronizes kernel/initrd assets, BLAKE2b-512 hashes, and /EFI/limine/limine.conf."),
                                Some("ls -la /boot/efi/EFI/limine"),
                            ),
                        );
                        if btn.clicked() {
                            action = BootloaderViewAction::SyncLimine;
                        }
                    });

                    ui.add_enabled_ui(limine_can_deploy_or_sync, |ui| {
                        let btn = widgets::button(
                            ui,
                            "Sync Snapper entries",
                            Some(Icon::Layers),
                            Kind::Normal,
                            Size::Small,
                        );
                        help_card::attach(
                            &btn,
                            &help_spec(
                                "Sync Snapper entries",
                                "Refreshes the list of Btrfs system snapshots shown in the Limine boot menu so you can boot into an earlier state if needed.",
                                &["Snapshots", "Limine"],
                                Some("Reads Snapper snapshots up to the configured boot menu depth and regenerates snapshot entries."),
                                Some("snapper list"),
                            ),
                        );
                        if btn.clicked() {
                            action = BootloaderViewAction::SyncSnapper;
                        }
                    });

                    ui.add_enabled_ui(limine_can_rollback, |ui| {
                        let btn = widgets::button(
                            ui,
                            "Rollback to GRUB",
                            Some(Icon::Shield),
                            Kind::Normal,
                            Size::Small,
                        );
                        help_card::attach(
                            &btn,
                            &help_spec(
                                "Rollback to GRUB",
                                "Switches your default UEFI boot entry back to standard Debian GRUB and disables Limine.",
                                &["GRUB", "Recovery"],
                                Some("Restores Debian GRUB as the first UEFI BootOrder entry without deleting your system files."),
                                Some("efibootmgr -v"),
                            ),
                        );
                        if btn.clicked() {
                            action = BootloaderViewAction::RollbackToGrub;
                        }
                    });
                });

                if open
                    && let Some(detail_action) = show_details_body(
                        ui,
                        model,
                        limine_can_write,
                        limine_can_deploy_or_sync,
                        &t,
                    )
                {
                    action = detail_action;
                }
            });

            if !model.limine_deployed {
                if let Some(wizard_action) = show_limine_wizard_card(
                    ui,
                    model,
                    wizard,
                    i18n,
                    total_mb,
                    free_mb,
                    limine_can_write,
                    limine_can_deploy_or_sync,
                    &t,
                ) {
                    action = wizard_action;
                }
                if let Some(customizer_action) =
                    show_limine_customizer_card(ui, model, customizer, limine_can_write, &t)
                {
                    action = customizer_action;
                }
            } else {
                if let Some(customizer_action) =
                    show_limine_customizer_card(ui, model, customizer, limine_can_write, &t)
                {
                    action = customizer_action;
                }
                if let Some(wizard_action) = show_limine_wizard_card(
                    ui,
                    model,
                    wizard,
                    i18n,
                    total_mb,
                    free_mb,
                    limine_can_write,
                    limine_can_deploy_or_sync,
                    &t,
                ) {
                    action = wizard_action;
                }
            }

            let limine_dirty = customizer.is_dirty();
            if limine_dirty {
                ui.add_space(76.0);
            }
            let limine_cmdline_valid = customizer.config.cmdline_extra.trim().is_empty()
                || grub::parse_and_validate_cmdline(&customizer.config.cmdline_extra).is_ok();
            let can_apply_limine = limine_can_write && limine_cmdline_valid;
            match widgets::floating_apply_bar(
                ui.ctx(),
                Id::unique("limine-floating-apply-bar"),
                limine_dirty,
                "Unsaved Limine changes",
                "Apply",
                can_apply_limine,
            ) {
                FloatingApplyAction::None => {}
                FloatingApplyAction::Discard => {
                    customizer.discard_changes();
                }
                FloatingApplyAction::Apply => {
                    let wp = customizer.local_wallpaper_path.trim();
                    action = BootloaderViewAction::ApplyLimineZone1 {
                        config: customizer.config.clone(),
                        local_wallpaper_path: (!wp.is_empty()).then(|| wp.to_owned()),
                    };
                }
            }
        }
        BootloaderTab::SystemdBoot => {
            let sdboot_can_write = can_write && sdboot_blocked.is_none();
            let sdboot_can_deploy = can_deploy_or_sync && sdboot_blocked.is_none();
            if let Some((reason, alt)) = sdboot_blocked {
                show_bootloader_lock_notice(
                    ui,
                    "systemd-boot deployment locked by RustGuard",
                    reason,
                    alt,
                    &t,
                );
            }
            if let Some(sd_action) = show_systemd_boot_tab(
                ui,
                model,
                sdboot_wizard,
                sdboot_customizer,
                total_mb,
                free_mb,
                tier,
                sdboot_can_write,
                sdboot_can_deploy,
                &t,
            ) {
                action = sd_action;
            }
        }
        BootloaderTab::Refind => {
            let refind_can_write = can_write && refind_blocked.is_none();
            let refind_can_deploy = can_deploy_or_sync && refind_blocked.is_none();
            if let Some((reason, alt)) = refind_blocked {
                show_bootloader_lock_notice(
                    ui,
                    "rEFInd deployment locked by RustGuard",
                    reason,
                    alt,
                    &t,
                );
            }
            if let Some(rf_action) = show_refind_tab(
                ui,
                model,
                refind_wizard,
                refind_customizer,
                total_mb,
                free_mb,
                tier,
                refind_can_write,
                refind_can_deploy,
                &t,
            ) {
                action = rf_action;
            }
        }
    }

    action
}

fn show_grub_status_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    total_mb: Option<u64>,
    free_mb: Option<u64>,
    tier: Option<EspCapacityTier>,
    can_rollback: bool,
    profile: Option<&DistroProfile>,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;
    let tile_tone = if model.grub_present {
        Tone::Ok
    } else {
        Tone::Warn
    };
    let (grub_title, grub_sub) = match profile {
        Some(p) if p.kind.is_ubuntu_family() => (
            "System GRUB",
            "Standard Ubuntu-family GRUB bootloader in /EFI/ubuntu and /boot/grub.",
        ),
        Some(p) if !p.kind.is_pure_debian() => (
            "System GRUB",
            "Standard system GRUB bootloader in /boot/grub and the EFI System Partition.",
        ),
        _ => (
            "Debian GRUB",
            "Standard Debian bootloader in /EFI/debian and /boot/grub.",
        ),
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Disk, tile_tone, true, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, grub_title, Txt::Title, t.text);
                widgets::label(ui, grub_sub, Txt::Body, t.text_muted);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    if model.grub_present {
                        widgets::badge(
                            ui,
                            &format!("GRUB ({} entries)", model.grub_entry_count),
                            Tone::Ok,
                            Some(Icon::Check),
                        );
                    } else {
                        widgets::badge(ui, "GRUB absent", Tone::Warn, None);
                    }
                    if model.secure_boot_enabled {
                        widgets::badge(ui, "Secure Boot on", Tone::Info, Some(Icon::Shield));
                    } else {
                        widgets::badge(ui, "Secure Boot off", Tone::Neutral, None);
                    }
                    if model.mok_enrolled {
                        widgets::badge(ui, "MOK enrolled", Tone::Ok, Some(Icon::Check));
                    }
                    let (tier_label, tier_tone, tier_icon) = esp_tier_badge(&model.esp, tier);
                    widgets::badge(ui, tier_label, tier_tone, tier_icon);
                });
            });
        });

        if show_esp_section(ui, model, total_mb, free_mb, tier, t) {
            action = Some(BootloaderViewAction::ConfigureReadonlyProbes);
        }

        if model.limine_enabled {
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(can_rollback, |ui| {
                    if widgets::button(
                        ui,
                        "Set GRUB as default",
                        Some(Icon::Shield),
                        Kind::Normal,
                        Size::Small,
                    )
                    .clicked()
                    {
                        action = Some(BootloaderViewAction::RollbackToGrub);
                    }
                });
            });
        }
    });

    action
}

#[allow(clippy::too_many_arguments)]
fn show_systemd_boot_tab(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    wizard: &mut SdbootWizardState,
    customizer: &mut SdbootCustomizerState,
    total_mb: Option<u64>,
    free_mb: Option<u64>,
    tier: Option<EspCapacityTier>,
    can_write: bool,
    can_deploy_or_sync: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;
    let can_rollback_sdboot = can_write && (model.sdboot_active || model.sdboot_deployed);

    let tile_tone = if !can_write || !can_deploy_or_sync {
        Tone::Bad
    } else if tier == Some(EspCapacityTier::Tight256To511MiB) {
        Tone::Warn
    } else if model.sdboot_active || model.sdboot_deployed {
        Tone::Ok
    } else {
        Tone::Neutral
    };

    // 1. Top Status Card
    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, tile_tone, true, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(ui, "systemd-boot", Txt::Title, t.text);
                    widgets::badge(
                        ui,
                        "Experimental (code reviewed)",
                        Tone::Neutral,
                        None,
                    );
                });
                widgets::label(
                    ui,
                    "Minimal UEFI Boot Loader Specification (BLS) menu with deduplicated ESP pool. Debian GRUB in /EFI/debian stays untouched as fallback.",
                    Txt::Body,
                    t.text_muted,
                );
                widgets::label(
                    ui,
                    "Code reviewed - not yet verified on bare-metal hardware.",
                    Txt::Small,
                    t.text_muted,
                );
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    if model.sdboot_active {
                        widgets::badge(ui, "systemd-boot active", Tone::Ok, Some(Icon::Check));
                    } else if model.sdboot_deployed || model.sdboot_loader_conf_present {
                        widgets::badge(ui, "systemd-boot deployed", Tone::Info, None);
                    } else {
                        widgets::badge(ui, "Not deployed", Tone::Neutral, None);
                    }

                    match model.sdboot_profile {
                        SdBootProfile::StandardShim => {
                            widgets::badge(
                                ui,
                                "Standard (Mode 1: Shim + MOK)",
                                Tone::Neutral,
                                Some(Icon::Shield),
                            );
                        }
                        SdBootProfile::UnifiedEacSbctl => {
                            widgets::badge(
                                ui,
                                "EAC + NVIDIA All-in-One (Mode 2: sbctl)",
                                Tone::Info,
                                Some(Icon::Shield),
                            );
                        }
                    }

                    match model.sdboot_dracut_overlay {
                        InitramfsOverlaySupport::DracutOverlayfs => {
                            widgets::badge(
                                ui,
                                "dracut 70overlayfs (bootable snapshots)",
                                Tone::Ok,
                                Some(Icon::Check),
                            );
                        }
                        InitramfsOverlaySupport::InitramfsToolsReadOnly => {
                            widgets::badge(
                                ui,
                                "initramfs-tools (Read-Only Rescue)",
                                Tone::Neutral,
                                None,
                            );
                        }
                    }

                    let (tier_label, tier_tone, tier_icon) = esp_tier_badge(&model.esp, tier);
                    widgets::badge(ui, tier_label, tier_tone, tier_icon);
                });
            });
        });

        if show_esp_section(ui, model, total_mb, free_mb, tier, t) {
            action = Some(BootloaderViewAction::ConfigureReadonlyProbes);
        }

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;

            ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                let btn = widgets::button(
                    ui,
                    "Test once (BootNext)",
                    Some(Icon::Restart),
                    Kind::Primary,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &help_spec(
                        "Test systemd-boot once (BootNext)",
                        "Deploys unified systemd-boot alongside GRUB and sets a one-shot UEFI BootNext entry for your next restart only. Restarting again returns to GRUB automatically.",
                        &["systemd-boot", "Safe test"],
                        Some("Stages EFI/norse-sdboot and loader/entries without touching /EFI/debian."),
                        Some("efibootmgr -v"),
                    ),
                );
                if btn.clicked() {
                    action = Some(BootloaderViewAction::DeploySdbootTestOnce {
                        profile: customizer.config.profile,
                    });
                }
            });

            ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                let btn = widgets::button(
                    ui,
                    "Sync Snapper",
                    Some(Icon::Layers),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &help_spec(
                        "Sync Snapper entries",
                        "Generates openSUSE-style Btrfs snapshot BLS entries and deduplicates shared kernels in the SHA-256-16 ESP pool.",
                        &["Snapshots", "systemd-boot"],
                        Some("Uses rd.overlay when dracut 70overlayfs is present, or Read-Only Rescue otherwise."),
                        Some("snapper list"),
                    ),
                );
                if btn.clicked() {
                    action = Some(BootloaderViewAction::SyncSdbootSnapper {
                        depth: customizer.config.snapper_depth,
                    });
                }
            });

            ui.add_enabled_ui(can_rollback_sdboot, |ui| {
                let btn = widgets::button(
                    ui,
                    "Rollback to GRUB",
                    Some(Icon::Shield),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &help_spec(
                        "Rollback to GRUB",
                        "Restores Debian GRUB as your first UEFI BootOrder entry without deleting your system files.",
                        &["GRUB", "Recovery"],
                        Some("Executes sdboot-rollback-grub using saved previous-bootorder.json."),
                        Some("efibootmgr -v"),
                    ),
                );
                if btn.clicked() {
                    action = Some(BootloaderViewAction::RollbackSdbootToGrub);
                }
            });
        });
    });

    // 2. Wizard ABOVE customizer when not deployed; BELOW customizer once deployed.
    if !model.sdboot_deployed {
        if let Some(wiz_action) = show_sdboot_wizard_card(
            ui,
            model,
            wizard,
            customizer,
            total_mb,
            free_mb,
            can_write,
            can_deploy_or_sync,
            t,
        ) {
            action = Some(wiz_action);
        }
        if let Some(cust_action) =
            show_sdboot_customizer_card(ui, model, customizer, can_write, t)
        {
            action = Some(cust_action);
        }
    } else {
        if let Some(cust_action) =
            show_sdboot_customizer_card(ui, model, customizer, can_write, t)
        {
            action = Some(cust_action);
        }
        if let Some(wiz_action) = show_sdboot_wizard_card(
            ui,
            model,
            wizard,
            customizer,
            total_mb,
            free_mb,
            can_write,
            can_deploy_or_sync,
            t,
        ) {
            action = Some(wiz_action);
        }
    }

    // 3. Single Floating Apply Bar (shown ONLY when sdboot_customizer.is_dirty()).
    let sdboot_dirty = customizer.is_dirty();
    if sdboot_dirty {
        ui.add_space(76.0);
    }
    let cmdline_valid = customizer.config.cmdline_extra.trim().is_empty()
        || grub::parse_and_validate_cmdline(&customizer.config.cmdline_extra).is_ok();
    let can_apply_sdboot = can_write && cmdline_valid;
    match widgets::floating_apply_bar(
        ui.ctx(),
        Id::unique("sdboot-floating-apply-bar"),
        sdboot_dirty,
        "Unsaved systemd-boot changes",
        "Apply",
        can_apply_sdboot,
    ) {
        FloatingApplyAction::None => {}
        FloatingApplyAction::Discard => {
            customizer.discard_changes();
        }
        FloatingApplyAction::Apply => {
            action = Some(BootloaderViewAction::ApplySdbootConfig {
                config: customizer.config.clone(),
            });
        }
    }

    action
}

#[allow(clippy::too_many_arguments)]
fn show_sdboot_wizard_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    wizard: &mut SdbootWizardState,
    customizer: &mut SdbootCustomizerState,
    total_mb: Option<u64>,
    free_mb: Option<u64>,
    can_write: bool,
    can_deploy_or_sync: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, Tone::Neutral, false, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, "systemd-boot guided setup", Txt::Title, t.text);
                widgets::label(
                    ui,
                    "4-step safe deployment alongside Debian GRUB with one-shot UEFI BootNext verification.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        });

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            for step in SdbootWizardStep::ALL {
                let active = wizard.step == step;
                let kind = if active { Kind::Normal } else { Kind::Ghost };
                let icon = if active { Some(Icon::Check) } else { None };
                if widgets::button(ui, step.label(), icon, kind, Size::Small).clicked() {
                    wizard.step = step;
                }
            }
        });

        ui.separator();

        match wizard.step {
            SdbootWizardStep::PreCheck => {
                widgets::label(
                    ui,
                    "Read-only environment check (zero elevation required):",
                    Txt::Small,
                    t.text_muted,
                );

                let esp_line = match (&model.esp, total_mb, free_mb) {
                    (EspProbe::Present(info), Some(tot), Some(free)) => format!(
                        "- UEFI FAT32 ESP: {} ({}, {free} MiB free / {tot} MiB total)",
                        info.mount_point.display(),
                        info.fs_type
                    ),
                    (EspProbe::Present(info), _, _) => format!(
                        "- UEFI FAT32 ESP: {} ({})",
                        info.mount_point.display(),
                        info.fs_type
                    ),
                    (EspProbe::Absent, _, _) => {
                        "- UEFI FAT32 ESP: absent (UEFI required)".to_owned()
                    }
                    (EspProbe::CannotLook(why), _, _) => {
                        format!("- UEFI FAT32 ESP: unreadable ({why})")
                    }
                };
                let sb_line = format!(
                    "- Secure Boot: {} | Setup Mode: {}",
                    if model.secure_boot_enabled { "on" } else { "off" },
                    match wizard.setup_mode_active {
                        Some(true) => "active (SetupMode = 1)",
                        Some(false) => "User Mode (SetupMode = 0)",
                        None => "unavailable",
                    }
                );
                let dracut_line = match model.sdboot_dracut_overlay {
                    InitramfsOverlaySupport::DracutOverlayfs => {
                        "- Initramfs: dracut 70overlayfs ready (writable rd.overlay Btrfs snapshot boot)"
                            .to_owned()
                    }
                    InitramfsOverlaySupport::InitramfsToolsReadOnly => {
                        "- Initramfs: initramfs-tools (snapshots boot in Read-Only Rescue mode; dracut is optional)"
                            .to_owned()
                    }
                };
                let snapper_line = format!(
                    "- Snapper: {} (policy {}, depth {})",
                    if wizard.snapper_present {
                        "configured (/etc/snapper/configs/root)"
                    } else {
                        "not configured"
                    },
                    model.sdboot_config.snapper_policy,
                    model.sdboot_config.snapper_depth
                );
                let efi_line = format!(
                    "- Binaries: bootctl ({}) | Debian shim-signed EFI ({}) | CachyOS EAC EFI ({}) | sbctl ({})",
                    if wizard.bootctl_present { "yes" } else { "no" },
                    if wizard.efi_signed_present {
                        "ready"
                    } else if wizard.efi_unsigned_present {
                        "unsigned only"
                    } else {
                        "not installed"
                    },
                    if wizard.cachyos_eac_efi_present
                        || model
                            .eac
                            .as_ref()
                            .is_some_and(|e| e.eac_boot_entry_staged)
                    {
                        "present"
                    } else {
                        "not staged"
                    },
                    if wizard.sbctl_bin_present {
                        "installed"
                    } else {
                        "optional"
                    }
                );

                for line in [esp_line, sb_line, dracut_line, snapper_line, efi_line] {
                    widgets::label(ui, line, Txt::Small, t.text);
                }

                if model.sdboot_dracut_overlay == InitramfsOverlaySupport::InitramfsToolsReadOnly {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        ui.add_enabled_ui(can_write, |ui| {
                            if widgets::button(
                                ui,
                                "Install dracut (optional)",
                                Some(Icon::Update),
                                Kind::Normal,
                                Size::Small,
                            )
                            .clicked()
                            {
                                action = Some(BootloaderViewAction::InstallDracutOptional);
                            }
                        });
                        widgets::label(
                            ui,
                            "Enables writable rd.overlay boot directly into Btrfs Snapper snapshots.",
                            Txt::Small,
                            t.text_muted,
                        );
                    });
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::button(
                        ui,
                        "Continue to profile",
                        None,
                        Kind::Primary,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = SdbootWizardStep::ChooseProfile;
                    }
                    if widgets::button(
                        ui,
                        "Re-check",
                        Some(Icon::Restart),
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.refresh_readonly();
                        action = Some(BootloaderViewAction::Refresh);
                    }
                });
            }
            SdbootWizardStep::ChooseProfile => {
                widgets::label(
                    ui,
                    "Choose how unified systemd-boot signs and boots your kernels:",
                    Txt::Small,
                    t.text_muted,
                );

                let narrow = ui.available_width() < 680.0;
                let profiles = [
                    (
                        SdBootProfile::StandardShim,
                        "Standard (Mode 1: Shim + MOK)",
                        "Uses Debian's signed shim + systemd-boot-efi-amd64-signed. Works immediately with Secure Boot without entering UEFI Setup Mode.",
                    ),
                    (
                        SdBootProfile::UnifiedEacSbctl,
                        "EAC + NVIDIA All-in-One (Mode 2: sbctl)",
                        "Uses sbctl custom keys in UEFI db alongside untouched CachyOS EAC CA. Boots daily kernels, CachyOS EAC, and Snapper snapshots from one menu.",
                    ),
                ];

                let draw_profile = |ui: &mut Ui,
                                    wizard: &mut SdbootWizardState,
                                    customizer: &mut SdbootCustomizerState,
                                    prof: SdBootProfile,
                                    title: &str,
                                    desc: &str| {
                    let selected = wizard.selected_profile == prof;
                    egui::Frame::new()
                        .fill(if selected { t.accent_soft } else { t.well })
                        .corner_radius(corner(t.r(radius::MD)))
                        .inner_margin(Margin::same(space::MD as i8))
                        .stroke(Stroke::new(
                            t.line,
                            if selected { t.accent } else { t.border },
                        ))
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = space::XS;
                            if widgets::button(
                                ui,
                                title,
                                if selected { Some(Icon::Check) } else { None },
                                if selected { Kind::Normal } else { Kind::Ghost },
                                Size::Small,
                            )
                            .clicked()
                            {
                                wizard.selected_profile = prof;
                                customizer.config.profile = prof;
                            }
                            widgets::label(ui, desc, Txt::Small, t.text_muted);
                        });
                };

                if narrow {
                    for (prof, title, desc) in profiles {
                        draw_profile(ui, wizard, customizer, prof, title, desc);
                    }
                } else {
                    ui.columns(2, |cols| {
                        for (col, (prof, title, desc)) in cols.iter_mut().zip(profiles) {
                            draw_profile(col, wizard, customizer, prof, title, desc);
                        }
                    });
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::button(
                        ui,
                        "Continue to test boot",
                        None,
                        Kind::Primary,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = SdbootWizardStep::TestOnce;
                    }
                    if widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_BACK), None, Kind::Ghost, Size::Small).clicked() {
                        wizard.step = SdbootWizardStep::PreCheck;
                    }
                });
            }
            SdbootWizardStep::TestOnce => {
                widgets::label(
                    ui,
                    format!(
                        "Selected profile: {}. Deploys EFI/norse-sdboot and sets one-shot UEFI BootNext without changing GRUB BootOrder.",
                        wizard.selected_profile.as_str()
                    ),
                    Txt::Small,
                    t.text_muted,
                );

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                        if widgets::button(
                            ui,
                            "Deploy & test once (BootNext)",
                            Some(Icon::Restart),
                            Kind::Primary,
                            Size::Small,
                        )
                        .clicked()
                        {
                            action = Some(BootloaderViewAction::DeploySdbootTestOnce {
                                profile: wizard.selected_profile,
                            });
                        }
                    });
                    if widgets::button(
                        ui,
                        "Next: Confirm default",
                        None,
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = SdbootWizardStep::ConfirmDefault;
                    }
                    if widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_BACK), None, Kind::Ghost, Size::Small).clicked() {
                        wizard.step = SdbootWizardStep::ChooseProfile;
                    }
                });
            }
            SdbootWizardStep::ConfirmDefault => {
                widgets::label(
                    ui,
                    "After verifying your trial boot into systemd-boot, lock it in as UEFI BootOrder #1 while keeping Debian GRUB untouched as #2.",
                    Txt::Small,
                    t.text_muted,
                );

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                        if widgets::button(
                            ui,
                            "Make systemd-boot default (keep GRUB #2)",
                            Some(Icon::Check),
                            Kind::Primary,
                            Size::Small,
                        )
                        .clicked()
                        {
                            action = Some(BootloaderViewAction::DeploySdbootPermanent {
                                profile: wizard.selected_profile,
                            });
                        }
                    });
                    if widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_BACK), None, Kind::Ghost, Size::Small).clicked() {
                        wizard.step = SdbootWizardStep::TestOnce;
                    }
                });
            }
        }

        if model.sdboot_deployed || model.sdboot_active {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(can_write, |ui| {
                    if widgets::button(
                        ui,
                        "Restore GRUB default",
                        Some(Icon::Shield),
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        action = Some(BootloaderViewAction::RollbackSdbootToGrub);
                    }
                });
            });
        }
    });

    action
}

fn paint_sdboot_live_preview(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    state: &mut SdbootCustomizerState,
    t: &Tokens,
) {
    let cfg = &state.config;
    let palette = paint::sdboot_uefi_console_colors();
    let width = ui.available_width().max(220.0);
    let compact = width < 460.0;
    let classic_vga = matches!(cfg.console_mode.as_str(), "0" | "1");
    let height = (width * 0.40).clamp(170.0, 250.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    response.widget_info(|| {
        WidgetInfo::labeled(Role::Button, true, "systemd-boot UEFI console preview")
    });
    let painter = ui.painter_at(rect);

    // Authentic matte-black UEFI monochrome console backdrop.
    painter.rect_filled(rect, corner(t.r(radius::MD)), palette.bg);
    let inner_pad = if compact { 10.0 } else { 16.0 };
    let inner = rect.shrink(inner_pad);
    let cp = painter.with_clip_rect(inner);

    let font_scale: f32 = if compact {
        0.86
    } else if classic_vga {
        1.10
    } else {
        1.0
    };
    let mono_row = FontId::monospace((12.5_f32 * font_scale).clamp(10.0, 15.0));
    let mono_small = FontId::monospace((10.5_f32 * font_scale).clamp(9.0, 12.0));

    // Top-right subtle console-mode indicator.
    cp.text(
        pos2(inner.right() - 4.0, inner.top() + 2.0),
        egui::Align2::RIGHT_TOP,
        format!("console-mode: {}", cfg.console_mode),
        mono_small.clone(),
        palette.fg_muted,
    );

    // Assemble authentic BLS menu rows in Zone 2 order.
    let kernels: Vec<String> = if !cfg.entry_order.is_empty() {
        cfg.entry_order.clone()
    } else if !model.sdboot_installed_kernels.is_empty() {
        model.sdboot_installed_kernels.clone()
    } else {
        vec![
            "7.3.7+deb14-amd64".to_owned(),
            "7.3.7-2-cachyos-bore".to_owned(),
        ]
    };

    let mut rows: Vec<String> = Vec::new();
    for rel in kernels.iter().take(4) {
        if rel.to_ascii_lowercase().contains("cachyos-eac") {
            rows.push(format!("Debian Linux (CachyOS EAC) {rel}"));
        } else {
            rows.push(format!("Debian Linux {rel}"));
        }
    }
    if cfg.snapper_depth > 0 {
        let snap_mode = match model.sdboot_dracut_overlay {
            InitramfsOverlaySupport::DracutOverlayfs => "rd.overlay",
            InitramfsOverlaySupport::InitramfsToolsReadOnly => "Read-Only Rescue",
        };
        rows.push(format!(
            "Debian Snapshot (#42, {} / up to {}, {snap_mode})",
            cfg.snapper_policy, cfg.snapper_depth
        ));
    }
    if cfg.auto_entries {
        rows.push("Windows Boot Manager (auto)".to_owned());
    }
    if cfg.auto_firmware {
        rows.push("Reboot Into Firmware Interface".to_owned());
    }
    if cfg.auto_reboot {
        rows.push("Reboot".to_owned());
    }
    if cfg.auto_poweroff {
        rows.push("Power Off".to_owned());
    }
    if rows.is_empty() {
        rows.push("Debian Linux".to_owned());
    }

    if state.preview_selected_idx >= rows.len() {
        state.preview_selected_idx = 0;
    }

    let row_h = if compact {
        18.0
    } else if classic_vga {
        23.0
    } else {
        20.0
    };
    let mut cursor_y = inner.top() + if compact { 16.0 } else { 20.0 };
    let click_pos: Option<Pos2> = if response.clicked() {
        response.interact_pointer_pos()
    } else {
        None
    };

    for (idx, label) in rows.iter().enumerate() {
        if cursor_y + row_h > inner.bottom() - 22.0 {
            break;
        }
        let row_rect = Rect::from_min_max(
            pos2(inner.left() + 4.0, cursor_y),
            pos2(inner.right() - 4.0, cursor_y + row_h),
        );
        if let Some(pos) = click_pos
            && row_rect.contains(pos)
        {
            state.preview_selected_idx = idx;
        }
        let is_selected = idx == state.preview_selected_idx;
        if is_selected {
            cp.rect_filled(row_rect, corner(0.0), palette.selected_bg);
        }
        cp.text(
            pos2(row_rect.left() + 6.0, row_rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            mono_row.clone(),
            if is_selected {
                palette.selected_fg
            } else {
                palette.fg
            },
        );
        cursor_y += row_h + 2.0;
    }

    // Bottom status line: timeout mode + optional @saved + keybindings (hides "e Edit" when editor is off).
    let mut footer_left = match cfg.timeout_mode.as_str() {
        "menu-hidden" => "Menu hidden (hold Space)".to_owned(),
        "menu-force" => "Menu forced (no auto-boot)".to_owned(),
        _ if cfg.timeout_secs == 0 => "Auto-boot: immediate".to_owned(),
        _ => format!("Boot in {}s...", cfg.timeout_secs),
    };
    if cfg.remember_last && !compact {
        footer_left.push_str(" [@saved]");
    }
    cp.text(
        pos2(inner.left() + 6.0, inner.bottom() - 9.0),
        egui::Align2::LEFT_CENTER,
        footer_left,
        mono_small.clone(),
        palette.fg_muted,
    );

    if width >= 430.0 {
        let keys = if cfg.editor {
            "Up/Down Select | Enter Boot | e Edit"
        } else {
            "Up/Down Select | Enter Boot"
        };
        cp.text(
            pos2(inner.right() - 6.0, inner.bottom() - 9.0),
            egui::Align2::RIGHT_CENTER,
            keys,
            mono_small,
            palette.fg_muted,
        );
    }

    painter.rect_stroke(
        rect,
        corner(t.r(radius::MD)),
        Stroke::new(t.line, palette.border),
        StrokeKind::Inside,
    );
}

fn show_sdboot_customizer_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    state: &mut SdbootCustomizerState,
    can_write: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;
    state.reconcile_entry_order(&model.sdboot_installed_kernels);

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        // Card Header
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, Tone::Neutral, false, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(ui, "systemd-boot menu customizer", Txt::Title, t.text);
                    if state.is_dirty() {
                        widgets::badge(ui, "Unsaved changes", Tone::Warn, None);
                    }
                });
                widgets::label(
                    ui,
                    "Zone 1 edits loader.conf, kernel parameters, and Snapper depth. Zone 2 controls BLS sort-key order while keeping paths and signatures locked.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        });

        // Live Monochrome UEFI Console Preview
        paint_sdboot_live_preview(ui, model, state, t);

        // Zone 1 Sub-Tab Strip
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            for (tab, label) in [
                (SdbootCustomizerTab::MenuBehavior, "Menu & behavior"),
                (SdbootCustomizerTab::KernelParams, "Kernel parameters"),
                (SdbootCustomizerTab::Snapshots, "Snapshots"),
            ] {
                let active = state.active_tab == tab;
                let kind = if active { Kind::Normal } else { Kind::Ghost };
                if widgets::button(ui, label, None, kind, Size::Small).clicked() {
                    state.active_tab = tab;
                }
            }
        });

        ui.separator();

        // Zone 1 Content
        let narrow = ui.available_width() < 680.0;
        match state.active_tab {
            SdbootCustomizerTab::MenuBehavior => {
                // Timeout mode + seconds
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(ui, "Timeout mode:", Txt::Small, t.text_muted);
                    for mode in ["seconds", "menu-hidden", "menu-force"] {
                        let active = state.config.timeout_mode == mode;
                        let kind = if active { Kind::Normal } else { Kind::Ghost };
                        if widgets::button(ui, mode, None, kind, Size::Small).clicked() {
                            state.config.timeout_mode = mode.to_owned();
                        }
                    }
                });

                if state.config.timeout_mode == "seconds" {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        widgets::label(
                            ui,
                            format!("Timeout: {}s", state.config.timeout_secs),
                            Txt::Label,
                            t.text_muted,
                        );
                        let dec = widgets::button(ui, "-", None, Kind::Ghost, Size::Small);
                        dec.widget_info(|| {
                            WidgetInfo::labeled(Role::Button, true, "Decrease systemd-boot timeout")
                        });
                        if dec.clicked() && state.config.timeout_secs > 0 {
                            state.config.timeout_secs -= 1;
                        }
                        let inc = widgets::button(ui, "+", None, Kind::Ghost, Size::Small);
                        inc.widget_info(|| {
                            WidgetInfo::labeled(Role::Button, true, "Increase systemd-boot timeout")
                        });
                        if inc.clicked() && state.config.timeout_secs < 30 {
                            state.config.timeout_secs += 1;
                        }
                    });
                }

                // console-mode
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    widgets::label(ui, "console-mode:", Txt::Small, t.text_muted);
                    for cm in ["keep", "auto", "max", "0", "1", "2"] {
                        let active = state.config.console_mode == cm;
                        let kind = if active { Kind::Normal } else { Kind::Ghost };
                        if widgets::button(ui, cm, None, kind, Size::Small).clicked() {
                            state.config.console_mode = cm.to_owned();
                        }
                    }
                });

                // secure-boot-enroll
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    widgets::label(ui, "secure-boot-enroll:", Txt::Small, t.text_muted);
                    for sbe in ["off", "manual", "if-safe"] {
                        let active = state.config.secure_boot_enroll == sbe;
                        let kind = if active { Kind::Normal } else { Kind::Ghost };
                        if widgets::button(ui, sbe, None, kind, Size::Small).clicked() {
                            state.config.secure_boot_enroll = sbe.to_owned();
                        }
                    }
                });

                // Boolean loader.conf switches
                let draw_col_a = |ui: &mut Ui, cfg: &mut SdBootConfig| {
                    ui.spacing_mut().item_spacing.y = space::SM;
                    for (flag, label) in [
                        (&mut cfg.remember_last, "Remember last booted entry (@saved)"),
                        (&mut cfg.editor, "Allow kernel command-line editor (e)"),
                        (&mut cfg.auto_entries, "Auto-detect other OS entries (auto-entries)"),
                        (&mut cfg.auto_firmware, "Show Firmware Setup entry (auto-firmware)"),
                    ] {
                        ui.horizontal_wrapped(|ui| {
                            let _ = paint::switch(ui, flag, label);
                            widgets::label(ui, label, Txt::Small, t.text);
                        });
                    }
                };
                let draw_col_b = |ui: &mut Ui, cfg: &mut SdBootConfig| {
                    ui.spacing_mut().item_spacing.y = space::SM;
                    for (flag, label) in [
                        (&mut cfg.auto_reboot, "Show Reboot entry (auto-reboot)"),
                        (&mut cfg.auto_poweroff, "Show Power Off entry (auto-poweroff)"),
                        (&mut cfg.beep, "PC speaker beep on menu open (beep)"),
                        (
                            &mut cfg.reboot_for_bitlocker,
                            "BitLocker reboot compatibility (reboot-for-bitlocker)",
                        ),
                    ] {
                        ui.horizontal_wrapped(|ui| {
                            let _ = paint::switch(ui, flag, label);
                            widgets::label(ui, label, Txt::Small, t.text);
                        });
                    }
                };

                if narrow {
                    draw_col_a(ui, &mut state.config);
                    draw_col_b(ui, &mut state.config);
                } else {
                    ui.columns(2, |cols| {
                        draw_col_a(&mut cols[0], &mut state.config);
                        draw_col_b(&mut cols[1], &mut state.config);
                    });
                }
            }
            SdbootCustomizerTab::KernelParams => {
                widgets::label(
                    ui,
                    "Base root=UUID=... and Btrfs subvolume flags in /etc/kernel/cmdline stay locked automatically. Toggle safe extra flags below:",
                    Txt::Small,
                    t.text_muted,
                );
                let draw_preset = |ui: &mut Ui,
                                   state: &mut SdbootCustomizerState,
                                   preset: grub::CmdlinePresetId| {
                    let mut val = grub::preset_active(&state.config.cmdline_extra, preset);
                    let sw_label = format!("systemd-boot: {}", preset.label());
                    ui.horizontal(|ui| {
                        let sw = paint::switch(ui, &mut val, &sw_label);
                        if sw.changed() {
                            state.config.cmdline_extra = grub::toggle_preset(
                                &state.config.cmdline_extra,
                                preset,
                                val,
                            );
                        }
                        ui.vertical(|ui| {
                            widgets::label(ui, preset.label(), Txt::Small, t.text);
                            widgets::label(
                                ui,
                                preset.tokens().join(" "),
                                Txt::Mono,
                                t.text_muted,
                            );
                        });
                    });
                };
                if narrow {
                    for preset in grub::CmdlinePresetId::ALL {
                        draw_preset(ui, state, preset);
                    }
                } else {
                    for pair in grub::CmdlinePresetId::ALL.chunks(2) {
                        ui.columns(2, |cols| {
                            for (col, preset) in cols.iter_mut().zip(pair.iter().copied()) {
                                draw_preset(col, state, preset);
                            }
                        });
                    }
                }
                widgets::label(
                    ui,
                    "Custom /etc/kernel/cmdline parameters",
                    Txt::Label,
                    t.text_muted,
                );
                let extra_in = ui.add_sized(
                    [ui.available_width().max(140.0), size::CONTROL],
                    egui::TextEdit::singleline(&mut state.config.cmdline_extra)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. quiet splash nowatchdog"),
                );
                extra_in.widget_info(|| {
                    WidgetInfo::labeled(
                        Role::TextInput,
                        true,
                        "systemd-boot custom kernel parameters",
                    )
                });
                if !state.config.cmdline_extra.trim().is_empty()
                    && let Err(msg) = grub::parse_and_validate_cmdline(&state.config.cmdline_extra)
                {
                    widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                        widgets::label(ui, msg, Txt::Small, t.text);
                    });
                }
            }
            SdbootCustomizerTab::Snapshots => {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(ui, "Snapshot policy:", Txt::Label, t.text_muted);
                    for pol in ["important", "daily", "recent"] {
                        let active = state.config.snapper_policy == pol;
                        let kind = if active { Kind::Normal } else { Kind::Ghost };
                        if widgets::button(ui, pol, None, kind, Size::Small).clicked() {
                            state.config.snapper_policy = pol.to_owned();
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label(
                        ui,
                        format!("Max boot menu snapshots: {}", state.config.snapper_depth),
                        Txt::Small,
                        t.text_muted,
                    );
                    ui.spacing_mut().slider_width =
                        (ui.available_width() - 210.0).clamp(110.0, 220.0);
                    let slider = ui.add(
                        egui::Slider::new(&mut state.config.snapper_depth, 0..=15)
                            .show_value(false)
                            .trailing_fill(true),
                    );
                    slider.widget_info(|| {
                        WidgetInfo::labeled(
                            Role::Slider,
                            true,
                            "systemd-boot Snapper snapshot depth",
                        )
                    });
                });
                widgets::label(
                    ui,
                    "Deduplicated ESP pool (EFI/norse-sdboot/pool/): live kernels and Snapper snapshots share SHA-256-16 vmlinuz/initrd blobs so multiple snapshots consume minimal ESP space.",
                    Txt::Small,
                    t.text_muted,
                );
            }
        }

        ui.separator();

        // Zone 2: Boot Entry Order (sort-key, drag-and-drop + Up/Down)
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(
                ui,
                "Zone 2 - Boot entry order (sort-key; drag or use Up/Down; paths and signatures stay locked)",
                Txt::Label,
                t.text,
            );
            if state.config.entry_order.is_empty() {
                widgets::label(
                    ui,
                    "No installed kernels detected yet; installed kernels will appear here automatically.",
                    Txt::Small,
                    t.text_muted,
                );
            } else {
                let len = state.config.entry_order.len();
                let mut swap_op: Option<(usize, usize)> = None;
                let mut drag_drop_target: Option<usize> = None;
                let row_avail = ui.available_width();
                let drag_w = (row_avail - 210.0).clamp(140.0, 320.0);

                for idx in 0..len {
                    let rel = state.config.entry_order[idx].clone();
                    let is_eac = rel.to_ascii_lowercase().contains("cachyos-eac");
                    let _ = ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        let tag = if idx == 0 {
                            "Default"
                        } else if is_eac {
                            "EAC"
                        } else {
                            "Fallback"
                        };
                        widgets::badge(
                            ui,
                            tag,
                            if idx == 0 { Tone::Info } else { Tone::Neutral },
                            None,
                        );
                        let (drag_rect, drag_resp) =
                            ui.allocate_exact_size(vec2(drag_w, 26.0), Sense::click_and_drag());
                        drag_resp.widget_info(|| {
                            WidgetInfo::labeled(
                                Role::Button,
                                true,
                                format!("Drag systemd-boot entry {rel}"),
                            )
                        });
                        if ui.is_rect_visible(drag_rect) {
                            let is_dragged = state.drag_source_idx == Some(idx);
                            let fill = if is_dragged { t.accent_soft } else { t.surface };
                            let edge = if is_dragged || drag_resp.hovered() {
                                t.accent
                            } else {
                                t.border
                            };
                            let dp = ui.painter().with_clip_rect(drag_rect);
                            dp.rect(
                                drag_rect,
                                corner(t.r(radius::SM)),
                                fill,
                                Stroke::new(t.line, edge),
                                StrokeKind::Inside,
                            );
                            dp.text(
                                pos2(drag_rect.left() + 8.0, drag_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                format!(":: Linux {rel}"),
                                FontId::monospace(12.0),
                                t.text,
                            );
                        }
                        if drag_resp.drag_started() {
                            state.drag_source_idx = Some(idx);
                        }
                        if state.drag_source_idx.is_some() && drag_resp.hovered() {
                            drag_drop_target = Some(idx);
                        }

                        ui.add_enabled_ui(idx > 0, |ui| {
                            let up = widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_UP), None, Kind::Ghost, Size::Small);
                            up.widget_info(|| {
                                WidgetInfo::labeled(
                                    Role::Button,
                                    idx > 0,
                                    format!("Move systemd-boot {rel} up"),
                                )
                            });
                            if up.clicked() {
                                swap_op = Some((idx, idx - 1));
                            }
                        });
                        ui.add_enabled_ui(idx + 1 < len, |ui| {
                            let dn = widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_DOWN), None, Kind::Ghost, Size::Small);
                            dn.widget_info(|| {
                                WidgetInfo::labeled(
                                    Role::Button,
                                    idx + 1 < len,
                                    format!("Move systemd-boot {rel} down"),
                                )
                            });
                            if dn.clicked() {
                                swap_op = Some((idx, idx + 1));
                            }
                        });
                    });
                }

                if let Some((a, b)) = swap_op {
                    state.config.entry_order.swap(a, b);
                } else if let (Some(src), Some(dst)) = (state.drag_source_idx, drag_drop_target)
                    && src != dst
                {
                    let item = state.config.entry_order.remove(src);
                    state.config.entry_order.insert(dst, item);
                    state.drag_source_idx = Some(dst);
                }
                if ui.input(|i| !i.pointer.primary_down()) {
                    state.drag_source_idx = None;
                }
            }
        });

        ui.separator();

        // Action Bar inside card: Check ESP & Signatures (+ repair on error) | Restore defaults
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;

            let (chk_label, chk_fill, chk_edge, chk_ink, chk_enabled) = match &state.check_state {
                SdbootCheckUiState::Idle => (
                    "Check ESP & Signatures",
                    t.surface,
                    t.border,
                    t.text,
                    true,
                ),
                SdbootCheckUiState::Checking => (
                    "Checking ESP...",
                    t.surface,
                    t.border,
                    t.text_muted,
                    false,
                ),
                SdbootCheckUiState::Ok(_) => (
                    "ESP & Signatures OK",
                    t.success_soft,
                    t.success,
                    t.success,
                    true,
                ),
                SdbootCheckUiState::Error(_) => (
                    "Check failed",
                    t.danger_soft,
                    t.danger,
                    t.danger,
                    true,
                ),
            };
            ui.add_enabled_ui(chk_enabled, |ui| {
                let galley = ui.painter().layout_no_wrap(
                    chk_label.to_owned(),
                    FontId::proportional(13.0),
                    chk_ink,
                );
                let sz = vec2(galley.size().x + 24.0, size::CONTROL);
                let (r_rect, resp) = ui.allocate_exact_size(sz, Sense::click());
                resp.widget_info(|| WidgetInfo::labeled(Role::Button, chk_enabled, chk_label));
                if ui.is_rect_visible(r_rect) {
                    ui.painter().rect(
                        r_rect,
                        corner(t.r(radius::MD)),
                        chk_fill,
                        Stroke::new(t.line, chk_edge),
                        StrokeKind::Inside,
                    );
                    ui.painter()
                        .galley(r_rect.center() - galley.size() / 2.0, galley, chk_ink);
                }
                if resp.clicked() {
                    state.check_state = SdbootCheckUiState::Checking;
                    action = Some(BootloaderViewAction::CheckSdboot);
                }
            });

            if matches!(state.check_state, SdbootCheckUiState::Error(_)) {
                ui.add_enabled_ui(can_write, |ui| {
                    let time_secs = ui.input(|i| i.time);
                    let (halo, stroke) = paint::breathing_accent_stroke(t.accent, time_secs);
                    let lbl = "Repair & Sync";
                    let galley = ui.painter().layout_no_wrap(
                        lbl.to_owned(),
                        FontId::proportional(13.0),
                        t.text,
                    );
                    let sz = vec2(galley.size().x + 26.0, size::CONTROL);
                    let (r_rect, resp) = ui.allocate_exact_size(sz, Sense::click());
                    resp.widget_info(|| WidgetInfo::labeled(Role::Button, can_write, lbl));
                    if ui.is_rect_visible(r_rect) {
                        ui.painter().rect_stroke(
                            r_rect.expand(2.0),
                            corner(t.r(radius::MD) + 2.0),
                            Stroke::new(3.0, halo),
                            StrokeKind::Outside,
                        );
                        ui.painter().rect(
                            r_rect,
                            corner(t.r(radius::MD)),
                            t.accent_soft,
                            stroke,
                            StrokeKind::Inside,
                        );
                        ui.painter()
                            .galley(r_rect.center() - galley.size() / 2.0, galley, t.text);
                    }
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(50));
                    if resp.clicked() {
                        action = Some(BootloaderViewAction::ApplySdbootConfig {
                            config: state.config.clone(),
                        });
                    }
                });
            }

            if widgets::button(ui, crate::tr(ui, Key::GUI_BL_RESTORE_DEFAULTS), None, Kind::Ghost, Size::Small).clicked() {
                let order = state.config.entry_order.clone();
                let profile = state.config.profile;
                state.config = SdBootConfig::default();
                state.config.entry_order = order;
                state.config.profile = profile;
            }
        });

        match &state.check_state {
            SdbootCheckUiState::Ok(msg) | SdbootCheckUiState::Error(msg) if !msg.is_empty() => {
                widgets::label(ui, msg, Txt::Small, t.text_muted);
            }
            _ => {}
        }

        widgets::label(
            ui,
            "Terminal: sudo debian-update sdboot-status  |  sudo debian-update sdboot-check  |  sudo debian-update sdboot-update",
            Txt::Mono,
            t.text_muted,
        );
    });

    action
}

#[allow(clippy::too_many_arguments)]
fn show_refind_tab(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    wizard: &mut RefindWizardState,
    customizer: &mut RefindCustomizerState,
    total_mb: Option<u64>,
    free_mb: Option<u64>,
    tier: Option<EspCapacityTier>,
    can_write: bool,
    can_deploy_or_sync: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;
    let can_rollback_refind = can_write && (model.refind_active || model.refind_deployed);

    let tile_tone = if !can_write || !can_deploy_or_sync {
        Tone::Bad
    } else if tier == Some(EspCapacityTier::Tight256To511MiB) || !model.refind_eac_hidden {
        Tone::Warn
    } else if model.refind_active || model.refind_deployed {
        Tone::Ok
    } else {
        Tone::Neutral
    };

    // 1. Top rEFInd Status Card
    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, tile_tone, true, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(ui, "rEFInd", Txt::Title, t.text);
                    widgets::badge(ui, "Experimental (untested)", Tone::Neutral, None);
                });
                widgets::label(
                    ui,
                    "Graphical UEFI boot manager in /EFI/refind with isolated norse-refind.conf drop-in. Debian GRUB in /EFI/debian stays untouched as fallback.",
                    Txt::Body,
                    t.text_muted,
                );
                widgets::label(
                    ui,
                    "Experimental - untested on hardware; theoretically supported.",
                    Txt::Small,
                    t.text_muted,
                );
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    if model.refind_active {
                        widgets::badge(ui, "rEFInd active", Tone::Ok, Some(Icon::Check));
                    } else if model.refind_deployed {
                        widgets::badge(ui, "rEFInd deployed", Tone::Info, None);
                    } else {
                        widgets::badge(ui, "Not deployed", Tone::Neutral, None);
                    }

                    match model.refind_signed_ok {
                        Some(true) => {
                            widgets::badge(
                                ui,
                                "refind_x64.efi signed",
                                Tone::Ok,
                                Some(Icon::Shield),
                            );
                        }
                        Some(false) => {
                            widgets::badge(
                                ui,
                                "refind_x64.efi unsigned",
                                Tone::Warn,
                                Some(Icon::Shield),
                            );
                        }
                        None => {
                            widgets::badge(
                                ui,
                                "Signature not verified",
                                Tone::Neutral,
                                Some(Icon::Shield),
                            );
                        }
                    }

                    if model.refind_btrfs_driver {
                        widgets::badge(ui, "btrfs_x64.efi ready", Tone::Ok, Some(Icon::Check));
                    } else {
                        widgets::badge(ui, "btrfs_x64.efi absent", Tone::Neutral, None);
                    }

                    if model.refind_eac_hidden {
                        widgets::badge(
                            ui,
                            "EAC hidden (PCR 7 safe)",
                            Tone::Ok,
                            Some(Icon::Check),
                        );
                    } else {
                        widgets::badge(ui, "EAC scan not hidden", Tone::Warn, None);
                    }

                    let (tier_label, tier_tone, tier_icon) = esp_tier_badge(&model.esp, tier);
                    widgets::badge(ui, tier_label, tier_tone, tier_icon);
                });
            });
        });

        if show_esp_section(ui, model, total_mb, free_mb, tier, t) {
            action = Some(BootloaderViewAction::ConfigureReadonlyProbes);
        }

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;

            ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                let btn = widgets::button(
                    ui,
                    "Test rEFInd once (BootNext)",
                    Some(Icon::Restart),
                    Kind::Primary,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &help_spec(
                        "Test rEFInd once (BootNext)",
                        "Deploys rEFInd into /EFI/refind alongside GRUB and sets a one-shot UEFI BootNext entry for your next restart only. Restarting again returns to GRUB automatically.",
                        &["rEFInd", "Safe test"],
                        Some("Stages EFI/refind/refind_x64.efi, btrfs_x64.efi, and include norse-refind.conf without modifying /EFI/debian."),
                        Some("efibootmgr -v"),
                    ),
                );
                if btn.clicked() {
                    action = Some(BootloaderViewAction::DeployRefindTestOnce);
                }
            });

            ui.add_enabled_ui(can_rollback_refind, |ui| {
                let btn = widgets::button(
                    ui,
                    "Rollback to GRUB",
                    Some(Icon::Shield),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &help_spec(
                        "Rollback to GRUB",
                        "Restores Debian GRUB as your first UEFI BootOrder entry without deleting your system files.",
                        &["GRUB", "Recovery"],
                        Some("Executes refind-rollback-grub using saved previous-bootorder.json."),
                        Some("efibootmgr -v"),
                    ),
                );
                if btn.clicked() {
                    action = Some(BootloaderViewAction::RollbackRefindToGrub);
                }
            });
        });
    });

    // 2. EAC Linux v2 BootNext Bridge Card (calm neutral surface; explains PCR 7 isolation)
    if let Some(eac_action) = show_refind_eac_bridge_card(ui, model, can_write, t) {
        action = Some(eac_action);
    }

    // 3. Wizard ABOVE customizer when not deployed; BELOW customizer once deployed.
    if !model.refind_deployed {
        if let Some(wiz_action) = show_refind_wizard_card(
            ui,
            model,
            wizard,
            total_mb,
            free_mb,
            can_write,
            can_deploy_or_sync,
            t,
        ) {
            action = Some(wiz_action);
        }
        if let Some(cust_action) =
            show_refind_customizer_card(ui, model, customizer, can_write, t)
        {
            action = Some(cust_action);
        }
    } else {
        if let Some(cust_action) =
            show_refind_customizer_card(ui, model, customizer, can_write, t)
        {
            action = Some(cust_action);
        }
        if let Some(wiz_action) = show_refind_wizard_card(
            ui,
            model,
            wizard,
            total_mb,
            free_mb,
            can_write,
            can_deploy_or_sync,
            t,
        ) {
            action = Some(wiz_action);
        }
    }

    // 4. Single Floating Apply Bar (shown ONLY when refind_customizer.is_dirty()).
    let refind_dirty = customizer.is_dirty();
    if refind_dirty {
        ui.add_space(76.0);
    }
    let config_valid = customizer.config.validate().is_ok();
    let can_apply_refind = can_write && config_valid;
    match widgets::floating_apply_bar(
        ui.ctx(),
        Id::unique("refind-floating-apply-bar"),
        refind_dirty,
        "Unsaved rEFInd changes",
        "Apply",
        can_apply_refind,
    ) {
        FloatingApplyAction::None => {}
        FloatingApplyAction::Discard => {
            customizer.discard_changes();
        }
        FloatingApplyAction::Apply => {
            action = Some(BootloaderViewAction::ApplyRefindConfig {
                config: customizer.config.clone(),
            });
        }
    }

    action
}

fn show_refind_eac_bridge_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    can_write: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;
    let eac_installed_and_staged = model
        .eac
        .as_ref()
        .is_some_and(EacBootloaderStatus::is_installed_and_staged);
    let eac_cert_enrolled = model
        .eac
        .as_ref()
        .is_some_and(|e| e.cert_enrolled_uefi_db);

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::SM;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(
                ui,
                Icon::Shield,
                if eac_installed_and_staged && model.refind_eac_hidden {
                    Tone::Ok
                } else {
                    Tone::Neutral
                },
                false,
                size::TILE,
            );
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(
                        ui,
                        "EAC Linux v2 - Direct UEFI BootNext bridge",
                        Txt::Title,
                        t.text,
                    );
                    if model.refind_eac_hidden {
                        widgets::badge(
                            ui,
                            "dont_scan protection active",
                            Tone::Ok,
                            Some(Icon::Check),
                        );
                    } else {
                        widgets::badge(
                            ui,
                            "dont_scan protection off",
                            Tone::Warn,
                            None,
                        );
                    }
                });
                widgets::label(
                    ui,
                    "Direct chainloading from rEFInd pollutes TPM2 PCR 7 with your local sbctl key. Instead, DebianUpdate adds a native rEFInd 0.14.2 firmware_bootnum entry (EfiResetCold -> wipes PCR 7 cleanly) and offers 1-click desktop/Steam BootNext jumps while hiding raw EFI/cachyos-eac binaries from auto-scan.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        });

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;
            let can_bootnext = can_write && eac_installed_and_staged && eac_cert_enrolled;
            ui.add_enabled_ui(can_bootnext, |ui| {
                let btn = widgets::button(
                    ui,
                    "Reboot into EAC mode (BootNext)",
                    Some(Icon::Restart),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &help_spec(
                        "Reboot into EAC mode (BootNext)",
                        "Sets a one-shot UEFI BootNext jump directly to CachyOS-signed systemd-boot and reboots. Next normal restart returns straight to rEFInd.",
                        &["EAC v2", "PCR 7 clean"],
                        Some("Skips rEFInd for one boot so PCR 7 contains only CachyOS EAC CA + platform firmware."),
                        Some("efibootmgr -v"),
                    ),
                );
                if btn.clicked() {
                    action = Some(BootloaderViewAction::EacBootNextReboot);
                }
            });

            ui.add_enabled_ui(eac_installed_and_staged, |ui| {
                let hover = if eac_installed_and_staged {
                    "Copies 'norse-eac-run %command%' for Steam Launch Options"
                } else {
                    "RustGuard: install and stage CachyOS EAC on the Kernels page first"
                };
                if widgets::button(
                    ui,
                    "Copy Steam launch option",
                    None,
                    Kind::Ghost,
                    Size::Small,
                )
                .on_hover_text(hover)
                .clicked()
                {
                    ui.ctx().copy_text("norse-eac-run %command%".to_owned());
                }
            });

            if eac_installed_and_staged {
                widgets::badge(ui, "PCR 7 clean path staged", Tone::Ok, Some(Icon::Check));
            } else {
                widgets::label(
                    ui,
                    "RustGuard: install and stage CachyOS EAC on the Kernels page to unlock EAC BootNext and Steam launch options.",
                    Txt::Small,
                    t.text_muted,
                );
            }
        });
        if eac_installed_and_staged {
            widgets::label(
                ui,
                "Steam Launch Options: norse-eac-run %command%  (auto-reboots into EAC and launches game on login)",
                Txt::Mono,
                t.text_muted,
            );
        }
    });

    action
}

#[allow(clippy::too_many_arguments)]
fn show_refind_wizard_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    wizard: &mut RefindWizardState,
    total_mb: Option<u64>,
    free_mb: Option<u64>,
    can_write: bool,
    can_deploy_or_sync: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, Tone::Neutral, false, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, "rEFInd guided setup", Txt::Title, t.text);
                widgets::label(
                    ui,
                    "4-step safe deployment alongside Debian GRUB with one-shot UEFI BootNext verification.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        });

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            for step in RefindWizardStep::ALL {
                let active = wizard.step == step;
                let kind = if active { Kind::Normal } else { Kind::Ghost };
                let icon = if active { Some(Icon::Check) } else { None };
                if widgets::button(ui, step.label(), icon, kind, Size::Small).clicked() {
                    wizard.step = step;
                }
            }
        });

        ui.separator();

        match wizard.step {
            RefindWizardStep::PreCheck => {
                widgets::label(
                    ui,
                    "Read-only environment check (zero elevation required):",
                    Txt::Small,
                    t.text_muted,
                );

                let esp_line = match (&model.esp, total_mb, free_mb) {
                    (EspProbe::Present(info), Some(tot), Some(free)) => format!(
                        "- UEFI FAT32 ESP: {} ({}, {free} MiB free / {tot} MiB total)",
                        info.mount_point.display(),
                        info.fs_type
                    ),
                    (EspProbe::Present(info), _, _) => format!(
                        "- UEFI FAT32 ESP: {} ({})",
                        info.mount_point.display(),
                        info.fs_type
                    ),
                    (EspProbe::Absent, _, _) => {
                        "- UEFI FAT32 ESP: absent (UEFI required)".to_owned()
                    }
                    (EspProbe::CannotLook(why), _, _) => {
                        format!("- UEFI FAT32 ESP: unreadable ({why})")
                    }
                };
                let pkg_line = format!(
                    "- Debian refind package: {}",
                    if wizard.refind_pkg_present {
                        "installed (/usr/sbin/refind-install)"
                    } else {
                        "not installed (helper installs refind on deploy)"
                    }
                );
                let sb_line = format!(
                    "- Secure Boot: {} | sbctl: {} | Setup Mode: {}",
                    if model.secure_boot_enabled { "on" } else { "off" },
                    if wizard.sbctl_bin_present {
                        "installed"
                    } else {
                        "optional"
                    },
                    match wizard.setup_mode_active {
                        Some(true) => "active (SetupMode = 1)",
                        Some(false) => "User Mode (SetupMode = 0)",
                        None => "unavailable",
                    }
                );
                let btrfs_line = format!(
                    "- Btrfs UEFI driver (btrfs_x64.efi): ESP {} | host package {}",
                    if model.refind_btrfs_driver { "present" } else { "absent" },
                    if wizard.btrfs_driver_src_present { "ready" } else { "missing" }
                );
                let grub_line = format!(
                    "- GRUB fallback (/EFI/debian): {}",
                    if model.grub_present {
                        "present and preserved as BootOrder #2"
                    } else {
                        "not detected"
                    }
                );

                for line in [esp_line, pkg_line, sb_line, btrfs_line, grub_line] {
                    widgets::label(ui, line, Txt::Small, t.text);
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::button(
                        ui,
                        "Continue to plan",
                        None,
                        Kind::Primary,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = RefindWizardStep::Plan;
                    }
                    if widgets::button(
                        ui,
                        "Re-check",
                        Some(Icon::Restart),
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.refresh_readonly();
                        action = Some(BootloaderViewAction::Refresh);
                    }
                });
            }
            RefindWizardStep::Plan => {
                widgets::label(
                    ui,
                    "Read-only deployment plan (no files modified yet):",
                    Txt::Small,
                    t.text_muted,
                );
                for line in [
                    format!("- Stage isolated binary: {}", refind::REFIND_EFI_REL),
                    format!(
                        "- Preserve user {} and append '{}' idempotently",
                        refind::REFIND_CONF_REL,
                        refind::REFIND_INCLUDE_LINE
                    ),
                    format!(
                        "- Write managed drop-in: {} (timeout, resolution, theme, non-EAC stanzas)",
                        refind::REFIND_DROPIN_REL
                    ),
                    format!(
                        "- Stage Btrfs driver: {} (when enabled)",
                        refind::REFIND_BTRFS_DRIVER_REL
                    ),
                    format!(
                        "- Enforce EAC PCR 7 hygiene: dont_scan_dirs {} + dont_scan_files {}",
                        refind::REFIND_EAC_DONT_SCAN_DIR,
                        refind::REFIND_EAC_DONT_SCAN_FILE
                    ),
                    "- Leave /EFI/debian, /EFI/limine, /EFI/norse-sdboot, and /EFI/cachyos-eac untouched".to_owned(),
                ] {
                    widgets::label(ui, line, Txt::Small, t.text);
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::button(
                        ui,
                        "Continue to test boot",
                        None,
                        Kind::Primary,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = RefindWizardStep::TestOnce;
                    }
                    if widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_BACK), None, Kind::Ghost, Size::Small).clicked() {
                        wizard.step = RefindWizardStep::PreCheck;
                    }
                });
            }
            RefindWizardStep::TestOnce => {
                widgets::label(
                    ui,
                    "Deploys /EFI/refind and sets a one-shot UEFI BootNext entry for your next reboot only. Your existing BootOrder stays unchanged until you confirm in Step 4.",
                    Txt::Small,
                    t.text_muted,
                );

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                        if widgets::button(
                            ui,
                            "Deploy & test rEFInd once (BootNext)",
                            Some(Icon::Restart),
                            Kind::Primary,
                            Size::Small,
                        )
                        .clicked()
                        {
                            action = Some(BootloaderViewAction::DeployRefindTestOnce);
                        }
                    });
                    if widgets::button(
                        ui,
                        "Next: Confirm default",
                        None,
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = RefindWizardStep::ConfirmDefault;
                    }
                    if widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_BACK), None, Kind::Ghost, Size::Small).clicked() {
                        wizard.step = RefindWizardStep::Plan;
                    }
                });
            }
            RefindWizardStep::ConfirmDefault => {
                widgets::label(
                    ui,
                    "After verifying your trial boot into rEFInd, lock it in as UEFI BootOrder #1 while keeping Debian GRUB untouched as #2.",
                    Txt::Small,
                    t.text_muted,
                );

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                        if widgets::button(
                            ui,
                            "Make rEFInd default (keep GRUB #2)",
                            Some(Icon::Check),
                            Kind::Primary,
                            Size::Small,
                        )
                        .clicked()
                        {
                            action = Some(BootloaderViewAction::DeployRefindPermanent);
                        }
                    });
                    if widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_BACK), None, Kind::Ghost, Size::Small).clicked() {
                        wizard.step = RefindWizardStep::TestOnce;
                    }
                });
            }
        }

        if model.refind_deployed || model.refind_active {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(can_write, |ui| {
                    if widgets::button(
                        ui,
                        "Restore GRUB default",
                        Some(Icon::Shield),
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        action = Some(BootloaderViewAction::RollbackRefindToGrub);
                    }
                });
            });
        }
    });

    action
}

fn paint_refind_live_preview(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    state: &mut RefindCustomizerState,
    t: &Tokens,
) {
    let cfg = &state.config;
    let palette = paint::refind_preview_colors(&cfg.theme_preset);
    let width = ui.available_width().max(220.0);
    let compact = width < 460.0;
    let height = (width * 0.36).clamp(170.0, 236.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    response.widget_info(|| {
        WidgetInfo::labeled(Role::Button, true, "rEFInd graphical boot menu preview")
    });
    let painter = ui.painter_at(rect);

    // Calm graphical framebuffer backdrop.
    painter.rect_filled(rect, corner(t.r(radius::MD)), palette.bg);
    let inner = rect.shrink(if compact { 8.0 } else { 14.0 });
    let cp = painter.with_clip_rect(inner);

    let title_font = FontId::proportional(if compact { 11.5 } else { 13.0 });
    let small_font = FontId::monospace(if compact { 9.5 } else { 10.5 });

    // Top subtle banner strip: theme preset + resolution.
    let banner_h = if compact { 22.0 } else { 26.0 };
    let banner_rect = Rect::from_min_max(
        inner.min,
        pos2(inner.right(), inner.top() + banner_h),
    );
    cp.rect_filled(banner_rect, corner(t.r(radius::SM)), palette.banner_bg);
    cp.text(
        pos2(banner_rect.left() + 8.0, banner_rect.center().y),
        egui::Align2::LEFT_CENTER,
        format!("rEFInd  |  preset: {}", cfg.theme_preset),
        small_font.clone(),
        palette.text,
    );
    cp.text(
        pos2(banner_rect.right() - 8.0, banner_rect.center().y),
        egui::Align2::RIGHT_CENTER,
        format!("res: {}", cfg.resolution),
        small_font.clone(),
        palette.text_muted,
    );

    // Assemble OS icon tiles from Zone 2 non-EAC kernels + optional Windows / Firmware.
    let kernels: Vec<String> = if !cfg.entry_order.is_empty() {
        cfg.entry_order.clone()
    } else if !model.refind_installed_kernels.is_empty() {
        model.refind_installed_kernels.clone()
    } else {
        vec![
            "7.3.7+deb14-amd64".to_owned(),
            "7.3.7-2-cachyos-bore".to_owned(),
        ]
    };

    let mut tiles: Vec<(&str, String)> = Vec::new();
    for rel in kernels.iter().take(if compact { 3 } else { 4 }) {
        let lower = rel.to_ascii_lowercase();
        let emblem = if lower.contains("cachyos") {
            "CACHY"
        } else {
            "DEB"
        };
        let caption = if lower.contains("cachyos") {
            format!("CachyOS {rel}")
        } else {
            format!("Debian {rel}")
        };
        tiles.push((emblem, caption));
    }
    if cfg.scanfor.iter().any(|s| s == "internal") && tiles.len() < (if compact { 3 } else { 5 }) {
        tiles.push(("WIN", "Windows Boot Manager".to_owned()));
    }
    if tiles.is_empty() {
        tiles.push(("DEB", "Debian Linux".to_owned()));
    }

    if state.preview_selected_idx >= tiles.len() {
        state.preview_selected_idx = 0;
    }

    let tile_count = tiles.len();
    let gap = if compact { 8.0 } else { 12.0 };
    let max_tile_w = if compact { 66.0 } else { 84.0 };
    let avail_w = (inner.width() - gap * (tile_count.saturating_sub(1) as f32)).max(60.0);
    let tile_w = (avail_w / tile_count as f32).clamp(48.0, max_tile_w);
    let tile_h = if compact { 58.0 } else { 70.0 };
    let row_w = tile_w * tile_count as f32 + gap * (tile_count.saturating_sub(1) as f32);
    let start_x = inner.center().x - row_w / 2.0;
    let tile_top = banner_rect.bottom() + if compact { 12.0 } else { 16.0 };

    let click_pos: Option<Pos2> = if response.clicked() {
        response.interact_pointer_pos()
    } else {
        None
    };

    for (idx, (emblem, _caption)) in tiles.iter().enumerate() {
        let x = start_x + idx as f32 * (tile_w + gap);
        let tile_rect = Rect::from_min_size(pos2(x, tile_top), vec2(tile_w, tile_h));
        if let Some(pos) = click_pos
            && tile_rect.contains(pos)
        {
            state.preview_selected_idx = idx;
        }
        let selected = idx == state.preview_selected_idx;
        let fill = if selected {
            palette.tile_selected_bg
        } else {
            palette.tile_bg
        };
        let edge = if selected {
            palette.tile_selected_border
        } else {
            palette.tile_border
        };
        cp.rect(
            tile_rect,
            corner(t.r(radius::MD)),
            fill,
            Stroke::new(if selected { 1.8 } else { t.line }, edge),
            StrokeKind::Inside,
        );

        // Minimal geometric OS badge inside tile.
        let badge_r = if compact { 14.0 } else { 17.0 };
        let badge_center = pos2(tile_rect.center().x, tile_rect.top() + tile_h * 0.42);
        cp.circle_stroke(
            badge_center,
            badge_r,
            Stroke::new(
                1.4,
                if selected {
                    palette.emblem_selected_fill
                } else {
                    palette.emblem_fill
                },
            ),
        );
        cp.text(
            badge_center,
            egui::Align2::CENTER_CENTER,
            *emblem,
            FontId::monospace(if compact { 8.5 } else { 9.5 }),
            if selected {
                palette.emblem_selected_fill
            } else {
                palette.emblem_fill
            },
        );
        cp.text(
            pos2(tile_rect.center().x, tile_rect.bottom() - 10.0),
            egui::Align2::CENTER_CENTER,
            if selected { "[Selected]" } else { "OS" },
            FontId::monospace(if compact { 8.5 } else { 9.0 }),
            if selected {
                palette.text
            } else {
                palette.text_muted
            },
        );
    }

    // Selected entry caption centered below OS tiles.
    let selected_caption = &tiles[state.preview_selected_idx].1;
    cp.text(
        pos2(inner.center().x, tile_top + tile_h + if compact { 12.0 } else { 16.0 }),
        egui::Align2::CENTER_CENTER,
        selected_caption,
        title_font,
        palette.text,
    );

    // Bottom timeout & hints bar.
    let timeout_str = if cfg.timeout == 0 {
        "Timeout: wait forever".to_owned()
    } else {
        format!("Auto-boot in {}s...", cfg.timeout)
    };
    cp.text(
        pos2(inner.left() + 6.0, inner.bottom() - 8.0),
        egui::Align2::LEFT_CENTER,
        timeout_str,
        small_font.clone(),
        palette.text_muted,
    );

    if !cfg.hide_ui_hints && width >= 430.0 {
        cp.text(
            pos2(inner.right() - 6.0, inner.bottom() - 8.0),
            egui::Align2::RIGHT_CENTER,
            "Left/Right Select | Enter Boot | F2 Options",
            small_font,
            palette.text_muted,
        );
    }

    painter.rect_stroke(
        rect,
        corner(t.r(radius::MD)),
        Stroke::new(t.line, palette.border),
        StrokeKind::Inside,
    );
}

fn show_refind_customizer_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    state: &mut RefindCustomizerState,
    can_write: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;
    state.reconcile_entry_order(&model.refind_installed_kernels);

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        // Card Header
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, Tone::Neutral, false, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(ui, "rEFInd menu customizer", Txt::Title, t.text);
                    if state.is_dirty() {
                        widgets::badge(ui, "Unsaved changes", Tone::Warn, None);
                    }
                });
                widgets::label(
                    ui,
                    "Zone 1 edits isolated norse-refind.conf settings without overwriting your custom refind.conf. Zone 2 orders non-EAC manual stanzas.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        });

        // Live Graphical rEFInd Menu Preview
        paint_refind_live_preview(ui, model, state, t);

        // Zone 1 Sub-Tab Strip
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            for (tab, label) in [
                (RefindCustomizerTab::AppearanceAndScan, "Appearance & scan"),
                (RefindCustomizerTab::KernelParams, "Kernel parameters"),
                (RefindCustomizerTab::EacAndDrivers, "EAC & drivers"),
            ] {
                let active = state.active_tab == tab;
                let kind = if active { Kind::Normal } else { Kind::Ghost };
                if widgets::button(ui, label, None, kind, Size::Small).clicked() {
                    state.active_tab = tab;
                }
            }
        });

        ui.separator();

        // Zone 1 Content
        let narrow = ui.available_width() < 680.0;
        match state.active_tab {
            RefindCustomizerTab::AppearanceAndScan => {
                // Timeout stepper (0..=60s)
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label(
                        ui,
                        format!("Timeout: {}s", state.config.timeout),
                        Txt::Label,
                        t.text_muted,
                    );
                    let dec = widgets::button(ui, "-", None, Kind::Ghost, Size::Small);
                    dec.widget_info(|| {
                        WidgetInfo::labeled(Role::Button, true, "Decrease rEFInd timeout")
                    });
                    if dec.clicked() && state.config.timeout > 0 {
                        state.config.timeout -= 1;
                    }
                    let inc = widgets::button(ui, "+", None, Kind::Ghost, Size::Small);
                    inc.widget_info(|| {
                        WidgetInfo::labeled(Role::Button, true, "Increase rEFInd timeout")
                    });
                    if inc.clicked() && state.config.timeout < 60 {
                        state.config.timeout += 1;
                    }
                });

                // Resolution selector
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    widgets::label(ui, "Resolution:", Txt::Small, t.text_muted);
                    for res in ["max", "1920 1080", "2560 1440", "3840 2160"] {
                        let active = state.config.resolution == res;
                        let kind = if active { Kind::Normal } else { Kind::Ghost };
                        if widgets::button(ui, res, None, kind, Size::Small).clicked() {
                            state.config.resolution = res.to_owned();
                        }
                    }
                });

                // Theme preset selector
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    widgets::label(ui, "Theme preset:", Txt::Small, t.text_muted);
                    for preset in ["norse-calm", "minimal", "default"] {
                        let active = state.config.theme_preset == preset;
                        let kind = if active { Kind::Normal } else { Kind::Ghost };
                        if widgets::button(ui, preset, None, kind, Size::Small).clicked() {
                            state.config.theme_preset = preset.to_owned();
                        }
                    }
                });

                // use_graphics_for selector
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    widgets::label(ui, "use_graphics_for:", Txt::Small, t.text_muted);
                    for ug in ["linux,windows", "linux", "none"] {
                        let active = state.config.use_graphics_for == ug;
                        let kind = if active { Kind::Normal } else { Kind::Ghost };
                        if widgets::button(ui, ug, None, kind, Size::Small).clicked() {
                            state.config.use_graphics_for = ug.to_owned();
                        }
                    }
                });

                // hide_ui_hints switch
                ui.horizontal_wrapped(|ui| {
                    let lbl = "Hide bottom UI hints and arrows (hideui hints,arrows)";
                    let _ = paint::switch(ui, &mut state.config.hide_ui_hints, lbl);
                    widgets::label(ui, lbl, Txt::Small, t.text);
                });

                // scanfor toggle chips
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::XS;
                    widgets::label(ui, "scanfor:", Txt::Small, t.text_muted);
                    for target in ["internal", "external", "manual", "optical", "firmware"] {
                        let present = state.config.scanfor.iter().any(|s| s == target);
                        let kind = if present { Kind::Normal } else { Kind::Ghost };
                        let icon = if present { Some(Icon::Check) } else { None };
                        if widgets::button(ui, target, icon, kind, Size::Small).clicked() {
                            if present {
                                if state.config.scanfor.len() > 1 {
                                    state.config.scanfor.retain(|s| s != target);
                                }
                            } else {
                                state.config.scanfor.push(target.to_owned());
                            }
                        }
                    }
                });

                // Optional custom theme include path
                widgets::label(
                    ui,
                    "Optional custom theme include (relative path under themes/.../theme.conf)",
                    Txt::Small,
                    t.text_muted,
                );
                let theme_in = ui.add_sized(
                    [ui.available_width().max(140.0), size::CONTROL],
                    egui::TextEdit::singleline(&mut state.config.custom_theme_include)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. themes/norse-frost/theme.conf"),
                );
                theme_in.widget_info(|| {
                    WidgetInfo::labeled(
                        Role::TextInput,
                        true,
                        "rEFInd custom theme include path",
                    )
                });
            }
            RefindCustomizerTab::KernelParams => {
                widgets::label(
                    ui,
                    "Base root=UUID=... and Btrfs subvolume flags stay locked automatically. Toggle safe extra flags for rEFInd manual stanzas below:",
                    Txt::Small,
                    t.text_muted,
                );
                let draw_preset = |ui: &mut Ui,
                                   state: &mut RefindCustomizerState,
                                   preset: grub::CmdlinePresetId| {
                    let mut val = grub::preset_active(&state.config.cmdline_extra, preset);
                    let sw_label = format!("rEFInd: {}", preset.label());
                    ui.horizontal(|ui| {
                        let sw = paint::switch(ui, &mut val, &sw_label);
                        if sw.changed() {
                            state.config.cmdline_extra = grub::toggle_preset(
                                &state.config.cmdline_extra,
                                preset,
                                val,
                            );
                        }
                        ui.vertical(|ui| {
                            widgets::label(ui, preset.label(), Txt::Small, t.text);
                            widgets::label(
                                ui,
                                preset.tokens().join(" "),
                                Txt::Mono,
                                t.text_muted,
                            );
                        });
                    });
                };
                if narrow {
                    for preset in grub::CmdlinePresetId::ALL {
                        draw_preset(ui, state, preset);
                    }
                } else {
                    for pair in grub::CmdlinePresetId::ALL.chunks(2) {
                        ui.columns(2, |cols| {
                            for (col, preset) in cols.iter_mut().zip(pair.iter().copied()) {
                                draw_preset(col, state, preset);
                            }
                        });
                    }
                }
                widgets::label(
                    ui,
                    "Custom rEFInd kernel parameters",
                    Txt::Label,
                    t.text_muted,
                );
                let extra_in = ui.add_sized(
                    [ui.available_width().max(140.0), size::CONTROL],
                    egui::TextEdit::singleline(&mut state.config.cmdline_extra)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. quiet splash nowatchdog"),
                );
                extra_in.widget_info(|| {
                    WidgetInfo::labeled(
                        Role::TextInput,
                        true,
                        "rEFInd custom kernel parameters",
                    )
                });
            }
            RefindCustomizerTab::EacAndDrivers => {
                ui.horizontal_wrapped(|ui| {
                    let lbl = "Deploy and verify Btrfs UEFI driver (EFI/refind/drivers_x64/btrfs_x64.efi)";
                    let _ = paint::switch(ui, &mut state.config.enable_btrfs_driver, lbl);
                    widgets::label(ui, lbl, Txt::Small, t.text);
                });
                ui.horizontal_wrapped(|ui| {
                    let lbl = "Hide EAC binaries from rEFInd scan (dont_scan_dirs EFI/cachyos-eac)";
                    let _ = paint::switch(ui, &mut state.config.hide_eac_entries, lbl);
                    widgets::label(ui, lbl, Txt::Small, t.text);
                });
                widgets::label(
                    ui,
                    format!(
                        "Protected EAC scan exclusions: {} | {}",
                        refind::REFIND_EAC_DONT_SCAN_DIR,
                        refind::REFIND_EAC_DONT_SCAN_FILE
                    ),
                    Txt::Mono,
                    t.text_muted,
                );
                widgets::label(
                    ui,
                    "Default selection override (optional; blank uses first Zone 2 entry)",
                    Txt::Small,
                    t.text_muted,
                );
                let def_in = ui.add_sized(
                    [ui.available_width().max(140.0), size::CONTROL],
                    egui::TextEdit::singleline(&mut state.config.default_selection)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. + or Debian"),
                );
                def_in.widget_info(|| {
                    WidgetInfo::labeled(
                        Role::TextInput,
                        true,
                        "rEFInd default selection override",
                    )
                });
            }
        }

        if let Err(msg) = state.config.validate() {
            widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                widgets::label(ui, msg, Txt::Small, t.text);
            });
        }

        ui.separator();

        // Zone 2: Non-EAC Manual Stanza Order (drag-and-drop + Up/Down)
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(
                ui,
                "Zone 2 - Manual stanza order (drag or use Up/Down; EAC kernels stay excluded and boot via BootNext)",
                Txt::Label,
                t.text,
            );
            if state.config.entry_order.is_empty() {
                widgets::label(
                    ui,
                    "No non-EAC kernels detected yet; installed kernels will appear here automatically.",
                    Txt::Small,
                    t.text_muted,
                );
            } else {
                let len = state.config.entry_order.len();
                let mut swap_op: Option<(usize, usize)> = None;
                let mut drag_drop_target: Option<usize> = None;
                let row_avail = ui.available_width();
                let drag_w = (row_avail - 210.0).clamp(140.0, 320.0);

                for idx in 0..len {
                    let rel = state.config.entry_order[idx].clone();
                    let _ = ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        let tag = if idx == 0 { "Default" } else { "Fallback" };
                        widgets::badge(
                            ui,
                            tag,
                            if idx == 0 { Tone::Info } else { Tone::Neutral },
                            None,
                        );
                        let (drag_rect, drag_resp) =
                            ui.allocate_exact_size(vec2(drag_w, 26.0), Sense::click_and_drag());
                        drag_resp.widget_info(|| {
                            WidgetInfo::labeled(
                                Role::Button,
                                true,
                                format!("Drag rEFInd entry {rel}"),
                            )
                        });
                        if ui.is_rect_visible(drag_rect) {
                            let is_dragged = state.drag_source_idx == Some(idx);
                            let fill = if is_dragged { t.accent_soft } else { t.surface };
                            let edge = if is_dragged || drag_resp.hovered() {
                                t.accent
                            } else {
                                t.border
                            };
                            let dp = ui.painter().with_clip_rect(drag_rect);
                            dp.rect(
                                drag_rect,
                                corner(t.r(radius::SM)),
                                fill,
                                Stroke::new(t.line, edge),
                                StrokeKind::Inside,
                            );
                            dp.text(
                                pos2(drag_rect.left() + 8.0, drag_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                format!(":: Linux {rel}"),
                                FontId::monospace(12.0),
                                t.text,
                            );
                        }
                        if drag_resp.drag_started() {
                            state.drag_source_idx = Some(idx);
                        }
                        if state.drag_source_idx.is_some() && drag_resp.hovered() {
                            drag_drop_target = Some(idx);
                        }

                        ui.add_enabled_ui(idx > 0, |ui| {
                            let up = widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_UP), None, Kind::Ghost, Size::Small);
                            up.widget_info(|| {
                                WidgetInfo::labeled(
                                    Role::Button,
                                    idx > 0,
                                    format!("Move rEFInd {rel} up"),
                                )
                            });
                            if up.clicked() {
                                swap_op = Some((idx, idx - 1));
                            }
                        });
                        ui.add_enabled_ui(idx + 1 < len, |ui| {
                            let dn = widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_DOWN), None, Kind::Ghost, Size::Small);
                            dn.widget_info(|| {
                                WidgetInfo::labeled(
                                    Role::Button,
                                    idx + 1 < len,
                                    format!("Move rEFInd {rel} down"),
                                )
                            });
                            if dn.clicked() {
                                swap_op = Some((idx, idx + 1));
                            }
                        });
                    });
                }

                if let Some((a, b)) = swap_op {
                    state.config.entry_order.swap(a, b);
                } else if let (Some(src), Some(dst)) = (state.drag_source_idx, drag_drop_target)
                    && src != dst
                {
                    let item = state.config.entry_order.remove(src);
                    state.config.entry_order.insert(dst, item);
                    state.drag_source_idx = Some(dst);
                }
                if ui.input(|i| !i.pointer.primary_down()) {
                    state.drag_source_idx = None;
                }
            }
        });

        ui.separator();

        // Action Bar inside card: Check rEFInd & Signatures (+ Repair & Sync on error) | Restore defaults
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;

            let (chk_label, chk_fill, chk_edge, chk_ink, chk_enabled) = match &state.check_state {
                RefindCheckUiState::Idle => (
                    "Check rEFInd & Signatures",
                    t.surface,
                    t.border,
                    t.text,
                    true,
                ),
                RefindCheckUiState::Checking => (
                    "Checking rEFInd...",
                    t.surface,
                    t.border,
                    t.text_muted,
                    false,
                ),
                RefindCheckUiState::Ok(_) => (
                    "rEFInd & Signatures OK",
                    t.success_soft,
                    t.success,
                    t.success,
                    true,
                ),
                RefindCheckUiState::Error(_) => (
                    "Check failed",
                    t.danger_soft,
                    t.danger,
                    t.danger,
                    true,
                ),
            };
            ui.add_enabled_ui(chk_enabled, |ui| {
                let galley = ui.painter().layout_no_wrap(
                    chk_label.to_owned(),
                    FontId::proportional(13.0),
                    chk_ink,
                );
                let sz = vec2(galley.size().x + 24.0, size::CONTROL);
                let (r_rect, resp) = ui.allocate_exact_size(sz, Sense::click());
                resp.widget_info(|| WidgetInfo::labeled(Role::Button, chk_enabled, chk_label));
                if ui.is_rect_visible(r_rect) {
                    ui.painter().rect(
                        r_rect,
                        corner(t.r(radius::MD)),
                        chk_fill,
                        Stroke::new(t.line, chk_edge),
                        StrokeKind::Inside,
                    );
                    ui.painter()
                        .galley(r_rect.center() - galley.size() / 2.0, galley, chk_ink);
                }
                if resp.clicked() {
                    state.check_state = RefindCheckUiState::Checking;
                    action = Some(BootloaderViewAction::CheckRefind);
                }
            });

            if matches!(state.check_state, RefindCheckUiState::Error(_)) {
                ui.add_enabled_ui(can_write, |ui| {
                    let time_secs = ui.input(|i| i.time);
                    let (halo, stroke) = paint::breathing_accent_stroke(t.accent, time_secs);
                    let lbl = "Repair & Sync";
                    let galley = ui.painter().layout_no_wrap(
                        lbl.to_owned(),
                        FontId::proportional(13.0),
                        t.text,
                    );
                    let sz = vec2(galley.size().x + 26.0, size::CONTROL);
                    let (r_rect, resp) = ui.allocate_exact_size(sz, Sense::click());
                    resp.widget_info(|| WidgetInfo::labeled(Role::Button, can_write, lbl));
                    if ui.is_rect_visible(r_rect) {
                        ui.painter().rect_stroke(
                            r_rect.expand(2.0),
                            corner(t.r(radius::MD) + 2.0),
                            Stroke::new(3.0, halo),
                            StrokeKind::Outside,
                        );
                        ui.painter().rect(
                            r_rect,
                            corner(t.r(radius::MD)),
                            t.accent_soft,
                            stroke,
                            StrokeKind::Inside,
                        );
                        ui.painter()
                            .galley(r_rect.center() - galley.size() / 2.0, galley, t.text);
                    }
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(50));
                    if resp.clicked() {
                        action = Some(BootloaderViewAction::ApplyRefindConfig {
                            config: state.config.clone(),
                        });
                    }
                });
            }

            if widgets::button(ui, crate::tr(ui, Key::GUI_BL_RESTORE_DEFAULTS), None, Kind::Ghost, Size::Small).clicked() {
                let order = state.config.entry_order.clone();
                state.config = RefindConfig::default();
                state.config.entry_order = order;
            }
        });

        match &state.check_state {
            RefindCheckUiState::Ok(msg) | RefindCheckUiState::Error(msg) if !msg.is_empty() => {
                widgets::label(ui, msg, Txt::Small, t.text_muted);
            }
            _ => {}
        }

        widgets::label(
            ui,
            "Terminal: sudo debian-update refind-status  |  sudo debian-update refind-check",
            Txt::Mono,
            t.text_muted,
        );
    });

    action
}

#[allow(clippy::too_many_arguments)]
fn show_limine_wizard_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    wizard: &mut LimineWizardState,
    i18n: &I18n,
    total_mb: Option<u64>,
    free_mb: Option<u64>,
    can_write: bool,
    can_deploy_or_sync: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        // Calm neutral header (no neon, no traffic-light banners).
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, Tone::Neutral, false, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(ui, i18n.get(Key::LIMINE_WIZARD_TITLE), Txt::Title, t.text);
                widgets::label(
                    ui,
                    i18n.get(Key::LIMINE_WIZARD_SUBTITLE),
                    Txt::Small,
                    t.text_muted,
                );
            });
        });

        // 4-step stepper bar (single accent for active step only).
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            for step in LimineWizardStep::ALL {
                let active = wizard.step == step;
                let kind = if active { Kind::Normal } else { Kind::Ghost };
                let icon = if active { Some(Icon::Check) } else { None };
                let label = i18n.get(step.title_key());
                if widgets::button(ui, label, icon, kind, Size::Small).clicked() {
                    wizard.step = step;
                }
            }
        });

        ui.separator();

        match wizard.step {
            LimineWizardStep::PreCheck => {
                widgets::label(
                    ui,
                    i18n.get(Key::LIMINE_WIZARD_PRECHECK_DESC),
                    Txt::Small,
                    t.text_muted,
                );

                let esp_line = match (&model.esp, total_mb, free_mb) {
                    (EspProbe::Present(info), Some(tot), Some(free)) => format!(
                        "UEFI ESP: {} ({free} MiB free / {tot} MiB total)",
                        info.mount_point.display()
                    ),
                    (EspProbe::Present(info), _, _) => {
                        format!("UEFI ESP: {}", info.mount_point.display())
                    }
                    (EspProbe::Absent, _, _) => "UEFI ESP: absent (UEFI required)".to_owned(),
                    (EspProbe::CannotLook(why), _, _) => format!("UEFI ESP: unreadable ({why})"),
                };
                let grub_line = if model.grub_present {
                    format!(
                        "Debian GRUB fallback: intact ({} entries, /EFI/debian untouched)",
                        model.grub_entry_count
                    )
                } else {
                    "Debian GRUB fallback: not detected".to_owned()
                };
                let bins_line = format!(
                    "Binaries: limine ({}) | sbctl ({})",
                    if wizard.limine_bin_present {
                        "installed"
                    } else {
                        "not installed"
                    },
                    if wizard.sbctl_bin_present {
                        "installed"
                    } else {
                        "optional"
                    },
                );
                let sb_line = format!(
                    "Secure Boot: {} | Setup Mode: {}",
                    if model.secure_boot_enabled { "on" } else { "off" },
                    match wizard.setup_mode_active {
                        Some(true) => "active (SetupMode = 1)",
                        Some(false) => "User Mode (SetupMode = 0)",
                        None => "unavailable",
                    }
                );
                let snap_line = format!(
                    "Snapper / Btrfs: policy {} (depth {}) | initramfs: {}",
                    model.snapper_policy,
                    model.snapper_depth,
                    if model.dracut_installed {
                        "dracut (rd.overlay bootable snapshots)"
                    } else {
                        "initramfs-tools (Read-Only Rescue snapshots)"
                    }
                );

                let auto_update_line =
                    "Automatic updates: kernel & initramfs hooks (zzz-norse-limine) sync automatically on every upgrade; Limine binary updates arrive via Update now."
                        .to_owned();

                for line in [
                    esp_line,
                    grub_line,
                    bins_line,
                    sb_line,
                    snap_line,
                    auto_update_line,
                ] {
                    widgets::label(ui, format!("- {line}"), Txt::Small, t.text);
                }

                if wizard.setup_mode_active == Some(false)
                    && model.signer_mode == SignerMode::Sbctl
                {
                    widgets::label(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_SETUP_MODE_HINT),
                        Txt::Small,
                        t.text_muted,
                    );
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if !wizard.limine_bin_present {
                        ui.add_enabled_ui(can_write, |ui| {
                            if widgets::button(
                                ui,
                                "Install Limine 12.11.3",
                                Some(Icon::Update),
                                Kind::Primary,
                                Size::Small,
                            )
                            .clicked()
                            {
                                action = Some(BootloaderViewAction::InstallLimineBinary);
                            }
                        });
                    }
                    let continue_kind = if wizard.limine_bin_present {
                        Kind::Primary
                    } else {
                        Kind::Normal
                    };
                    if widgets::button(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_CONTINUE_PLAN),
                        None,
                        continue_kind,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = LimineWizardStep::PlanVerify;
                    }
                    if widgets::button(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_RECHECK),
                        Some(Icon::Restart),
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.refresh_readonly();
                        action = Some(BootloaderViewAction::Refresh);
                    }
                });
            }
            LimineWizardStep::PlanVerify => {
                widgets::label(
                    ui,
                    i18n.get(Key::LIMINE_WIZARD_PLAN_DESC),
                    Txt::Small,
                    t.text_muted,
                );
                for key in [
                    Key::LIMINE_WIZARD_PLAN_FILES,
                    Key::LIMINE_WIZARD_PLAN_CRYPTO,
                    Key::LIMINE_WIZARD_PLAN_EAC,
                    Key::LIMINE_WIZARD_PLAN_GRUB,
                ] {
                    widgets::label(ui, format!("- {}", i18n.get(key)), Txt::Small, t.text);
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::button(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_CONTINUE_DEPLOY),
                        None,
                        Kind::Primary,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = LimineWizardStep::DeployTestOnce;
                    }
                    if widgets::button(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_BACK),
                        None,
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = LimineWizardStep::PreCheck;
                    }
                });
            }
            LimineWizardStep::DeployTestOnce => {
                widgets::label(
                    ui,
                    i18n.get(Key::LIMINE_WIZARD_DEPLOY_DESC),
                    Txt::Small,
                    t.text_muted,
                );

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                        if widgets::button(
                            ui,
                            i18n.get(Key::LIMINE_WIZARD_BTN_TEST_ONCE),
                            Some(Icon::Restart),
                            Kind::Primary,
                            Size::Small,
                        )
                        .clicked()
                        {
                            action = Some(BootloaderViewAction::DeployLimineTestOnce);
                        }
                    });
                    if model.signer_mode == SignerMode::Sbctl
                        && wizard.setup_mode_active == Some(true)
                    {
                        ui.add_enabled_ui(can_write, |ui| {
                            if widgets::button(
                                ui,
                                i18n.get(Key::LIMINE_WIZARD_BTN_SETUP_SBCTL),
                                Some(Icon::Shield),
                                Kind::Normal,
                                Size::Small,
                            )
                            .clicked()
                            {
                                action = Some(BootloaderViewAction::SetupSbctl);
                            }
                        });
                    }
                    if widgets::button(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_CONTINUE_CONFIRM),
                        None,
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = LimineWizardStep::ConfirmLockIn;
                    }
                    if widgets::button(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_BACK),
                        None,
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = LimineWizardStep::PlanVerify;
                    }
                });
            }
            LimineWizardStep::ConfirmLockIn => {
                widgets::label(
                    ui,
                    i18n.get(Key::LIMINE_WIZARD_CONFIRM_DESC),
                    Txt::Small,
                    t.text_muted,
                );

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    ui.add_enabled_ui(can_deploy_or_sync, |ui| {
                        if widgets::button(
                            ui,
                            i18n.get(Key::LIMINE_WIZARD_BTN_LOCK_IN),
                            Some(Icon::Check),
                            Kind::Primary,
                            Size::Small,
                        )
                        .clicked()
                        {
                            action = Some(BootloaderViewAction::DeployLiminePermanent);
                        }
                    });
                    if widgets::button(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_BACK),
                        None,
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        wizard.step = LimineWizardStep::DeployTestOnce;
                    }
                });
            }
        }

        // Discreet escape hatch across all steps whenever Limine is deployed or enabled.
        if model.limine_deployed || model.limine_enabled {
            ui.horizontal(|ui| {
                ui.add_enabled_ui(can_write, |ui| {
                    if widgets::button(
                        ui,
                        i18n.get(Key::LIMINE_WIZARD_BTN_ROLLBACK),
                        Some(Icon::Shield),
                        Kind::Ghost,
                        Size::Small,
                    )
                    .clicked()
                    {
                        action = Some(BootloaderViewAction::RollbackToGrub);
                    }
                });
            });
        }
    });

    action
}

fn show_eac_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    overlay_locked: bool,
    eac_blocked_reason: Option<&str>,
    is_non_debian: bool,
    running_eac_kernel: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let eac = model.eac.as_ref()?;
    let mut action = None;
    let details_id = Id::unique("doctor-bootloader-eac-details");
    let open = details_open(ui, details_id);

    let (badge_label, badge_tone) = eac.effective_badge();
    let eac_installed_and_staged = eac.is_installed_and_staged();
    let eac_removable = eac.eac_boot_entry_staged || eac.eac_kernel_installed.is_some();
    let grub_label = if is_non_debian {
        "system GRUB"
    } else {
        "Debian GRUB"
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Shield, Tone::Neutral, false, size::TILE);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::expander(ui, "Details", open).clicked() {
                    toggle_details(ui, details_id, open);
                    ui.ctx().request_repaint();
                }

                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label_line(
                        ui,
                        "EAC Linux v2 (alongside GRUB)",
                        Txt::Title,
                        t.text,
                    );
                    widgets::badge(ui, badge_label, badge_tone, None);
                });
            });
        });

        let summary = match &eac.eac_kernel_installed {
            Some(rel) if eac.eac_boot_entry_staged => {
                format!(
                    "CachyOS EAC kernel {rel} is staged in EFI/cachyos-eac. Daily boots stay on GRUB; use one-time BootNext to enter EAC mode."
                )
            }
            Some(rel) => {
                format!(
                    "CachyOS EAC kernel {rel} is installed, but the isolated systemd-boot ESP entry is not staged yet."
                )
            }
            None => {
                "Not set up yet. Keeps your daily GRUB untouched and boots CachyOS EAC Linux v2 on demand via UEFI BootNext with CachyOS prebuilt NVIDIA modules (never MOK-signed)."
                    .to_owned()
            }
        };
        widgets::label(ui, summary, Txt::Small, t.text_muted);
        if let Some(reason) = eac_blocked_reason {
            widgets::label(ui, reason, Txt::Small, t.text_muted);
        }

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;

            let can_boot_eac = !overlay_locked
                && eac_blocked_reason.is_none()
                && eac_installed_and_staged
                && eac.cert_enrolled_uefi_db;
            ui.add_enabled_ui(can_boot_eac, |ui| {
                let btn = widgets::button(
                    ui,
                    "Reboot into EAC mode (once)",
                    Some(Icon::Restart),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &help_spec(
                        "Reboot into EAC mode (once)",
                        &format!(
                            "Sets a one-time UEFI BootNext entry to CachyOS EAC Linux v2 and restarts. The restart after that returns to {grub_label} automatically."
                        ),
                        &["EAC Linux v2", "BootNext"],
                        Some("Runs efibootmgr --bootnext against the isolated CachyOS EAC UEFI entry without modifying default BootOrder."),
                        Some("debian-update eac"),
                    ),
                );
                if btn.clicked() {
                    action = Some(BootloaderViewAction::EacBootNextReboot);
                }
            });

            ui.add_enabled_ui(eac_installed_and_staged, |ui| {
                let hover = if eac_installed_and_staged {
                    "Copies 'norse-eac-run %command%' for Steam Launch Options"
                } else {
                    "RustGuard: install and stage CachyOS EAC on the Kernels page first"
                };
                if widgets::button(
                    ui,
                    "Copy Steam launch option",
                    None,
                    Kind::Ghost,
                    Size::Small,
                )
                .on_hover_text(hover)
                .clicked()
                {
                    ui.ctx().copy_text("norse-eac-run %command%".to_owned());
                }
            });

            if eac_installed_and_staged {
                ui.add_enabled_ui(!overlay_locked && eac_blocked_reason.is_none(), |ui| {
                    let sync_btn = widgets::button(
                        ui,
                        "Sync GRUB EAC menu",
                        Some(Icon::Layers),
                        Kind::Ghost,
                        Size::Small,
                    );
                    help_card::attach(
                        &sync_btn,
                        &help_spec(
                            "Sync GRUB EAC menu",
                            &format!(
                                "Adds or updates the '{} (Easy Anti-Cheat)' entry at the bottom of GRUB without reinstalling EAC: stages & signs bootnext-eac.efi on GRUB 2.12/2.14, or switches to native efibootnext on GRUB 2.16+.",
                                if is_non_debian { "Linux" } else { "Debian" }
                            ),
                            &["GRUB", "EAC Linux v2", "No reinstall"],
                            Some("Writes /boot/efi/EFI/norse-eac/bootnext-eac.efi (if GRUB < 2.16), /etc/grub.d/42_norse_eac_bootnext, and runs update-grub."),
                            Some("sudo /usr/libexec/debian-update-helper repair"),
                        ),
                    );
                    if sync_btn.clicked() {
                        action = Some(BootloaderViewAction::SyncGrubEacBootnext);
                    }
                });
            }

            if eac_removable {
                let can_remove_eac =
                    !overlay_locked && eac_blocked_reason.is_none() && !running_eac_kernel;
                ui.add_enabled_ui(can_remove_eac, |ui| {
                    let mut btn = widgets::button(
                        ui,
                        "Remove EAC mode",
                        Some(Icon::Shield),
                        Kind::Ghost,
                        Size::Small,
                    );
                    help_card::attach(
                        &btn,
                        &help_spec(
                            "Remove EAC mode",
                            &format!(
                                "Removes the isolated EFI/cachyos-eac files, initramfs hook, GRUB drop-in, UEFI boot entry, and EAC kernel/module packages, and updates {grub_label} while leaving your UEFI Secure Boot keys intact."
                            ),
                            &["EAC Linux v2", "Rollback"],
                            Some("Executes helper verb eac-rollback (uninstalls EAC packages, runs update-grub, and removes ESP/NVRAM artifacts); never deletes UEFI db/PK/KEK keys."),
                            Some("efibootmgr -v"),
                        ),
                    );
                    if running_eac_kernel {
                        btn = btn.on_disabled_hover_text(
                            "Reboot into a normal kernel before removing EAC mode",
                        );
                    } else if let Some(reason) = eac_blocked_reason {
                        btn = btn.on_disabled_hover_text(reason);
                    }
                    if btn.clicked() {
                        action = Some(BootloaderViewAction::EacRollback);
                    }
                });
            }
        });
        if eac_installed_and_staged {
            widgets::label(
                ui,
                "Steam Launch Options: norse-eac-run %command%  |  GRUB 2.16+ auto-adds native efibootnext menu entry.",
                Txt::Mono,
                t.text_muted,
            );
        } else {
            widgets::label(
                ui,
                "RustGuard: EAC controls stay locked until linux-cachyos-eac and the isolated EFI/cachyos-eac boot entry are installed and verified.",
                Txt::Small,
                t.text_muted,
            );
        }

        if open {
            ui.add_space(space::XS);
            let check_line = format!(
                "Secure Boot: {} | TPM 2.0: {} | IOMMU enforcing: {} | CachyOS CA in UEFI db: {}",
                if eac.secure_boot_enabled { "on" } else { "off" },
                if eac.tpm2_present { "yes" } else { "no" },
                if eac.iommu_enforcing { "yes" } else { "no" },
                if eac.cert_enrolled_uefi_db { "yes" } else { "no" },
            );
            widgets::label(ui, check_line, Txt::Small, t.text_muted);

            if eac.recovery_key_risk {
                widgets::label(
                    ui,
                    "Note: LUKS TPM PCR binding or Windows BitLocker detected - keep recovery keys handy before changing UEFI db.",
                    Txt::Small,
                    t.text_muted,
                );
            }

            for finding in &eac.findings {
                widgets::label(ui, format!("- {finding}"), Txt::Small, t.text_muted);
            }
        }
    });

    action
}

fn show_grub_cmdline_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    cmdline: &mut GrubCmdlineEditorState,
    t: &Tokens,
) {
    let details_id = Id::unique("doctor-bootloader-cmdline-details");
    let open = details_open(ui, details_id);

    let validation = grub::parse_and_validate_cmdline(&cmdline.draft);
    let dirty = cmdline.is_dirty();
    let tile_tone = if validation.is_err() {
        Tone::Bad
    } else if dirty {
        Tone::Warn
    } else if model.grub_drop_in_present {
        Tone::Ok
    } else {
        Tone::Neutral
    };

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Tweaks, tile_tone, true, size::TILE);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                let preview_btn = widgets::expander(ui, crate::tr(ui, Key::GUI_BL_PREVIEW_RAW), open);
                help_card::attach(
                    &preview_btn,
                    &help_spec(
                        "GRUB config preview",
                        "Shows the exact drop-in configuration file that will be written and any read-only base kernel options.",
                        &["GRUB", "Preview"],
                        Some(&format!(
                            "Previews {} and read-only GRUB_CMDLINE_LINUX.",
                            grub::CMDLINE_DROP_IN_PATH
                        )),
                        Some("cat /etc/default/grub"),
                    ),
                );
                if preview_btn.clicked() {
                    toggle_details(ui, details_id, open);
                }

                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(ui, "GRUB boot options", Txt::Title, t.text);
                    widgets::label(
                        ui,
                        "Toggle common desktop and gaming boot options or edit custom kernel parameters safely.",
                        Txt::Body,
                        t.text_muted,
                    );

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        if model.grub_drop_in_present {
                            widgets::badge(ui, "Custom options active", Tone::Info, None);
                        } else {
                            widgets::badge(ui, "GRUB defaults", Tone::Neutral, None);
                        }
                        if dirty {
                            widgets::badge(ui, "Modified", Tone::Warn, None);
                        }
                    });
                });
            });
        });

        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::SM;
            if ui.available_width() < 680.0 {
                for preset in grub::CmdlinePresetId::ALL {
                    show_preset_cell(ui, preset, cmdline, t);
                }
            } else {
                for pair in grub::CmdlinePresetId::ALL.chunks(2) {
                    ui.columns(2, |cols| {
                        for (col, preset) in cols.iter_mut().zip(pair.iter().copied()) {
                            show_preset_cell(col, preset, cmdline, t);
                        }
                    });
                }
            }
        });

        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(ui, "Custom kernel parameters", Txt::Label, t.text_muted);
            let input = ui.add_sized(
                [ui.available_width().max(180.0), size::CONTROL],
                egui::TextEdit::singleline(&mut cmdline.draft)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("e.g. quiet splash"),
            );
            input.widget_info(|| {
                WidgetInfo::labeled(Role::TextInput, true, "GRUB kernel command line parameters")
            });
            help_card::attach(
                &input,
                &help_spec(
                    "Custom kernel parameters",
                    "Space-separated options passed to the Linux kernel on boot. Toggling any switch above updates this line automatically while keeping your custom entries.",
                    &["GRUB", "Kernel"],
                    Some(
                        "Sets GRUB_CMDLINE_LINUX_DEFAULT. Boot-critical keys (root=, rootflags=, init=, initrd=, BOOT_IMAGE=) and shell metacharacters are blocked for safety.",
                    ),
                    Some("cat /proc/cmdline"),
                ),
            );
        });

        match &validation {
            Err(msg) => {
                widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                    widgets::label(ui, msg, Txt::Body, t.text);
                });
            }
            Ok(tokens) => {
                if dirty {
                    let diff = format_cmdline_diff(&cmdline.original, tokens);
                    if !diff.is_empty() {
                        widgets::label(ui, format!("Changes: {diff}"), Txt::Mono, t.text_muted);
                    }
                }
            }
        }

        if open {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(
                    ui,
                    format!("Drop-in preview ({})", grub::CMDLINE_DROP_IN_PATH),
                    Txt::Label,
                    t.text_muted,
                );
                if let Ok(tokens) = &validation {
                    match grub::render_cmdline_drop_in(tokens) {
                        Ok(rendered) => {
                            widgets::label(ui, rendered.trim_end(), Txt::Mono, t.text_muted);
                        }
                        Err(err) => {
                            widgets::label(ui, err, Txt::Small, t.text_muted);
                        }
                    }
                }
                if !model.grub_cmdline_linux.trim().is_empty() {
                    widgets::label(
                        ui,
                        format!(
                            "GRUB_CMDLINE_LINUX (read-only): {}",
                            model.grub_cmdline_linux
                        ),
                        Txt::Mono,
                        t.text_muted,
                    );
                }
            });
        }
    });
}

fn show_preset_cell(
    ui: &mut Ui,
    preset: grub::CmdlinePresetId,
    cmdline: &mut GrubCmdlineEditorState,
    t: &Tokens,
) {
    let mut active = grub::preset_active(&cmdline.draft, preset);
    let before = active;
    egui::Frame::new()
        .fill(t.well)
        .corner_radius(corner(t.r(radius::MD)))
        .inner_margin(Margin::symmetric(space::MD as i8, space::SM as i8))
        .stroke(Stroke::new(t.line, t.border))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    let sw = paint::switch(ui, &mut active, preset.label());
                    help_card::attach(&sw, &preset_help_spec(preset));
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        widgets::title_sub(ui, preset.label(), Some(preset.summary()), t);
                    });
                });
            });
        });
    if active != before {
        cmdline.draft = grub::toggle_preset(&cmdline.draft, preset, active);
    }
}

fn format_cmdline_diff(original: &str, updated_tokens: &[String]) -> String {
    let orig_tokens: Vec<&str> = original.split_whitespace().collect();
    let mut parts = Vec::new();
    for tok in updated_tokens {
        if !orig_tokens.contains(&tok.as_str()) {
            parts.push(format!("+{tok}"));
        }
    }
    for tok in &orig_tokens {
        if !updated_tokens.iter().any(|t| t == tok) {
            parts.push(format!("-{tok}"));
        }
    }
    parts.join(" ")
}

fn show_esp_section(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    total_mb: Option<u64>,
    free_mb: Option<u64>,
    tier: Option<EspCapacityTier>,
    t: &Tokens,
) -> bool {
    let mut configure_probes_clicked = false;
    match &model.esp {
        EspProbe::Absent => {
            widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                widgets::label(
                    ui,
                    "No mounted EFI System Partition was detected at /boot/efi, /efi, or /boot. Limine deploy and sync are disabled.",
                    Txt::Body,
                    t.text,
                );
            });
        }
        EspProbe::CannotLook(reason) => {
            widgets::notice(ui, Tone::Warn, Icon::Lock, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                widgets::label(
                    ui,
                    "EFI System Partition could not be inspected unprivileged",
                    Txt::Label,
                    t.text,
                );
                widgets::label(ui, reason, Txt::Small, t.text_muted);
                if widgets::button(
                    ui,
                    "Enable read-only ESP access...",
                    Some(Icon::Shield),
                    Kind::Ghost,
                    Size::Small,
                )
                .clicked()
                {
                    configure_probes_clicked = true;
                }
            });
        }
        EspProbe::Present(info) => {
            let mount_text = format!(
                "ESP: {} ({}, {})",
                info.mount_point.display(),
                info.device,
                info.fs_type
            );
            widgets::label(ui, mount_text, Txt::Mono, t.text_muted);

            if let (Some(total), Some(free)) = (total_mb, free_mb) {
                let used = total.saturating_sub(free);
                let fraction = if total > 0 {
                    (used as f32 / total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let bar_tone = match tier {
                    Some(EspCapacityTier::RefuseUnder256MiB) => Tone::Bad,
                    Some(EspCapacityTier::Tight256To511MiB) => Tone::Warn,
                    Some(EspCapacityTier::Standard512To1023MiB)
                    | Some(EspCapacityTier::Optimal1GiBPlus) => Tone::Ok,
                    None => Tone::Accent,
                };
                paint_esp_bar(ui, fraction, bar_tone, t);
                widgets::label(
                    ui,
                    format!("{used} MiB used of {total} MiB ({free} MiB free)"),
                    Txt::Small,
                    t.text_muted,
                );
            }

            if tier == Some(EspCapacityTier::RefuseUnder256MiB)
                || total_mb.is_some_and(|mb| mb < 256)
            {
                widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                    widgets::label(
                        ui,
                        "ESP capacity is below 256 MiB: unsafe for dual-kernel mirroring and atomic Limine staging. Limine deploy and sync are refused; GRUB remains untouched.",
                        Txt::Body,
                        t.text,
                    );
                });
            }
        }
    }
    configure_probes_clicked
}

fn paint_esp_bar(ui: &mut Ui, fraction: f32, tone: Tone, t: &Tokens) {
    let width = ui.available_width().max(64.0);
    let height = 8.0;
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let p = ui.painter();
    let r = corner(t.r(radius::SM));
    p.rect(
        rect,
        r,
        t.well,
        Stroke::new(t.line, t.border),
        StrokeKind::Inside,
    );
    let fill_w = (rect.width() * fraction.clamp(0.0, 1.0)).max(0.0);
    if fill_w > 0.5 {
        let filled = Rect::from_min_size(rect.min, vec2(fill_w, rect.height()));
        p.rect_filled(filled, r, tone.ink(t));
    }
}

fn show_details_body(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    can_write: bool,
    can_deploy_or_sync: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;

    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = space::SM;

        widgets::label(
            ui,
            format!(
                "Snapper policy: {} (boot menu depth: {})",
                model.snapper_policy, model.snapper_depth
            ),
            Txt::Small,
            t.text_muted,
        );

        let initrd_note = if model.dracut_installed {
            "Initramfs generator: dracut detected (supports overlay snapshot boot via rd.overlay)."
        } else {
            "Initramfs generator: initramfs-tools (snapshot entries boot in rescue-only mode unless dracut is installed)."
        };
        widgets::label(ui, initrd_note, Txt::Small, t.text_muted);

        if !model.dual_verdict_summary.is_empty() {
            widgets::label(
                ui,
                format!("Dual-loader triad verdict: {}", model.dual_verdict_summary),
                Txt::Small,
                t.text_muted,
            );
        }

        ui.add_enabled_ui(can_deploy_or_sync, |ui| {
            let btn = widgets::button(
                ui,
                "Make Limine default (permanent)",
                Some(Icon::Disk),
                Kind::Ghost,
                Size::Small,
            );
            help_card::attach(
                &btn,
                &help_spec(
                    "Make Limine default (permanent)",
                    "Sets Limine as your default bootloader on every restart. Only use this after testing Limine once with BootNext.",
                    &["Limine", "UEFI BootOrder"],
                    Some("Updates UEFI BootOrder via the privileged helper while keeping Debian GRUB intact as a fallback entry."),
                    Some("efibootmgr -v"),
                ),
            );
            if btn.clicked() {
                action = Some(BootloaderViewAction::DeployLiminePermanent);
            }
        });

        widgets::notice(ui, Tone::Warn, Icon::Shield, |ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(
                ui,
                "Advanced Secure Boot Mode 2 (sbctl custom keys)",
                Txt::Label,
                t.text,
            );
            widgets::label(
                ui,
                "Everyday systems should stay on Mode 1 (Debian shim + MOK). Mode 2 replaces firmware PK/KEK/db keys, requires UEFI Setup Mode, and keeps Microsoft keys to avoid Option ROM lockouts.",
                Txt::Small,
                t.text_muted,
            );
            ui.add_enabled_ui(can_write, |ui| {
                let btn = widgets::button(
                    ui,
                    "Set up sbctl (Mode 2, Setup Mode + --microsoft)",
                    Some(Icon::Lock),
                    Kind::Normal,
                    Size::Small,
                );
                help_card::attach(
                    &btn,
                    &help_spec(
                        "Set up sbctl (Mode 2)",
                        "Enrolls your own Secure Boot signing keys with Microsoft's Option ROM keys preserved. Requires placing your UEFI firmware into Setup Mode first.",
                        &["Secure Boot", "Advanced"],
                        Some("Creates and enrolls custom PK/KEK/db keys using sbctl with --microsoft enabled."),
                        Some("sbctl status"),
                    ),
                );
                if btn.clicked() {
                    action = Some(BootloaderViewAction::SetupSbctl);
                }
            });
        });
    });

    action
}

// ------------------------------------------------------------------ Limine Two-Zone Customizer

fn decode_wallpaper_color_image(path: &std::path::Path) -> Result<ColorImage, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Cannot read wallpaper: {e}"))?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("Wallpaper file exceeds 16 MiB preview limit.".to_owned());
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let (w, h, pixels) = if ext == "png" || bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        decode_png_pixels(&bytes)?
    } else if ext == "bmp" || bytes.starts_with(b"BM") {
        decode_bmp_pixels(&bytes)?
    } else if ext == "jpg" || ext == "jpeg" {
        return Err(
            "JPEG wallpapers are hashed and used by Limine on boot; PNG and BMP also preview live."
                .to_owned(),
        );
    } else {
        return Err("Unsupported wallpaper format (use PNG, BMP, or JPEG).".to_owned());
    };

    // Downsample large wallpapers cleanly for lightweight GPU texture preview (max 960x540).
    let max_w = 960usize;
    let max_h = 540usize;
    if w <= max_w && h <= max_h {
        Ok(ColorImage::from_rgba_unmultiplied([w, h], &pixels))
    } else {
        let scale = (max_w as f32 / w as f32).min(max_h as f32 / h as f32);
        let nw = ((w as f32 * scale).round() as usize).max(1);
        let nh = ((h as f32 * scale).round() as usize).max(1);
        let mut out = vec![0u8; nw * nh * 4];
        for ny in 0..nh {
            let sy = (ny * h / nh).min(h - 1);
            for nx in 0..nw {
                let sx = (nx * w / nw).min(w - 1);
                let src = (sy * w + sx) * 4;
                let dst = (ny * nw + nx) * 4;
                out[dst..dst + 4].copy_from_slice(&pixels[src..src + 4]);
            }
        }
        Ok(ColorImage::from_rgba_unmultiplied([nw, nh], &out))
    }
}

fn decode_png_pixels(bytes: &[u8]) -> Result<(usize, usize, Vec<u8>), String> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("PNG decode failed: {e}"))?;
    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| "PNG image too large".to_owned())?;
    let mut buf = vec![0u8; buf_size];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("PNG frame failed: {e}"))?;
    let w = info.width as usize;
    let h = info.height as usize;
    let raw = &buf[..info.buffer_size()];
    let rgba = match info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(w * h * 4);
            for px in raw.chunks_exact(3) {
                out.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(w * h * 4);
            for px in raw.chunks_exact(2) {
                out.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(w * h * 4);
            for &g in raw {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        other => return Err(format!("Unsupported PNG color type {other:?}")),
    };
    Ok((w, h, rgba))
}

fn decode_bmp_pixels(bytes: &[u8]) -> Result<(usize, usize, Vec<u8>), String> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        return Err("Invalid BMP header.".to_owned());
    }
    let data_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let width = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let height_raw = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
    if width <= 0 || height_raw == 0 || (bpp != 24 && bpp != 32) || compression != 0 {
        return Err("Only uncompressed 24-bit or 32-bit BMP previews are supported.".to_owned());
    }
    let w = width as usize;
    let h = height_raw.unsigned_abs() as usize;
    let top_down = height_raw < 0;
    let bytes_per_px = (bpp / 8) as usize;
    let row_stride = (w * bytes_per_px).div_ceil(4) * 4;
    if data_offset + row_stride * h > bytes.len() {
        return Err("Truncated BMP image data.".to_owned());
    }
    let mut rgba = vec![0u8; w * h * 4];
    for row in 0..h {
        let src_row = if top_down { row } else { h - 1 - row };
        let src_off = data_offset + src_row * row_stride;
        for col in 0..w {
            let p = src_off + col * bytes_per_px;
            let dst = (row * w + col) * 4;
            rgba[dst] = bytes[p + 2];
            rgba[dst + 1] = bytes[p + 1];
            rgba[dst + 2] = bytes[p];
            rgba[dst + 3] = if bytes_per_px == 4 { bytes[p + 3] } else { 255 };
        }
    }
    Ok((w, h, rgba))
}

fn ensure_wallpaper_texture(
    ctx: &egui::Context,
    model: &BootloaderOverviewModel,
    state: &mut LimineCustomizerState,
) {
    let candidate = if !state.local_wallpaper_path.trim().is_empty() {
        state.local_wallpaper_path.trim().to_owned()
    } else if let Some(rel) = state.config.wallpaper_rel.as_deref() {
        if let EspProbe::Present(info) = &model.esp {
            info.mount_point.join(rel).to_string_lossy().into_owned()
        } else {
            format!("/boot/efi/{rel}")
        }
    } else {
        String::new()
    };

    if candidate == state.wallpaper_loaded_key {
        return;
    }
    state.wallpaper_loaded_key = candidate.clone();
    state.wallpaper_texture = None;
    state.wallpaper_preview_note = None;

    if candidate.is_empty() {
        return;
    }
    let path = std::path::Path::new(&candidate);
    if !path.is_file() {
        state.wallpaper_preview_note = Some(format!(
            "Preview unavailable for {candidate} (file not readable from user session)."
        ));
        return;
    }
    match decode_wallpaper_color_image(path) {
        Ok(img) => {
            let tex = ctx.load_texture(
                format!("limine-wallpaper-preview-{candidate}"),
                img,
                TextureOptions::LINEAR,
            );
            state.wallpaper_texture = Some(tex);
        }
        Err(note) => {
            state.wallpaper_preview_note = Some(note);
        }
    }
}

fn limine_color_field_hex_mut(cfg: &mut LimineZone1Config, field: LimineColorField) -> &mut String {
    match field {
        LimineColorField::Backdrop => &mut cfg.backdrop,
        LimineColorField::TermBg => &mut cfg.term_background,
        LimineColorField::TermFg => &mut cfg.term_foreground,
        LimineColorField::SelectedFg => &mut cfg.term_foreground_bright,
        LimineColorField::SelectedBg => &mut cfg.term_background_bright,
        LimineColorField::Branding => &mut cfg.branding_color,
        LimineColorField::Help => &mut cfg.help_color,
    }
}

fn limine_color_field_label(field: LimineColorField) -> &'static str {
    match field {
        LimineColorField::Backdrop => "Backdrop",
        LimineColorField::TermBg => "Text background",
        LimineColorField::TermFg => "Text",
        LimineColorField::SelectedFg => "Selected text",
        LimineColorField::SelectedBg => "Selected highlight",
        LimineColorField::Branding => "Title",
        LimineColorField::Help => "Help text",
    }
}

fn paint_limine_live_preview(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    state: &mut LimineCustomizerState,
    t: &Tokens,
) {
    ensure_wallpaper_texture(ui.ctx(), model, state);

    let cfg = &state.config;
    let width = ui.available_width().max(220.0);
    let compact = width < 460.0;
    let height = (width * 0.42).clamp(170.0, 260.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    let painter = ui.painter_at(rect);

    let backdrop_col = paint::parse_hex_color(&cfg.backdrop, 255);
    let panel_alpha = ((u16::from(cfg.term_background_alpha.min(100)) * 255) / 100) as u8;
    let panel_bg = paint::parse_hex_color(&cfg.term_background, panel_alpha);
    let text_col = paint::parse_hex_color(&cfg.term_foreground, 255);
    let sel_fg = paint::parse_hex_color(&cfg.term_foreground_bright, 255);
    let sel_bg = paint::parse_hex_color(&cfg.term_background_bright, 235);
    let brand_col = paint::parse_hex_color(&cfg.branding_color, 255);
    let help_col = paint::parse_hex_color(&cfg.help_color, 255);

    // 1. Canvas backdrop + real wallpaper (stretched = edge-to-edge full rect).
    painter.rect_filled(rect, corner(t.r(radius::MD)), backdrop_col);
    if let Some(tex) = &state.wallpaper_texture {
        let tint = paint::image_tint_white();
        let tex_size = tex.size_vec2();
        match cfg.wallpaper_style.as_str() {
            "centered" => {
                let scale = (rect.width() / tex_size.x.max(1.0))
                    .min(rect.height() / tex_size.y.max(1.0))
                    .min(1.0);
                let draw_size = tex_size * scale;
                let draw_rect = Rect::from_center_size(rect.center(), draw_size);
                painter.image(
                    tex.id(),
                    draw_rect,
                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                    tint,
                );
            }
            "tiled" => {
                let tile_w = (tex_size.x * 0.35).clamp(64.0, rect.width());
                let tile_h = (tex_size.y * 0.35).clamp(48.0, rect.height());
                let mut y = rect.top();
                while y < rect.bottom() {
                    let mut x = rect.left();
                    while x < rect.right() {
                        let tr = Rect::from_min_size(pos2(x, y), vec2(tile_w, tile_h));
                        painter.image(
                            tex.id(),
                            tr,
                            Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                            tint,
                        );
                        x += tile_w;
                    }
                    y += tile_h;
                }
            }
            _ => {
                // "stretched": fill the entire boot screen edge-to-edge.
                painter.image(
                    tex.id(),
                    rect,
                    Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                    tint,
                );
            }
        }
    }

    // 2. Limine terminal panel box.
    let margin_x = (rect.width() * if compact { 0.04 } else { 0.08 }).clamp(8.0, 44.0);
    let margin_y = (rect.height() * if compact { 0.08 } else { 0.10 }).clamp(10.0, 32.0);
    let term_rect = Rect::from_min_max(
        pos2(rect.left() + margin_x, rect.top() + margin_y),
        pos2(rect.right() - margin_x, rect.bottom() - margin_y),
    );
    painter.rect(
        term_rect,
        corner(4.0),
        panel_bg,
        Stroke::new(1.0, paint::color_with_alpha(brand_col, 85)),
        StrokeKind::Inside,
    );
    let term_painter = painter.with_clip_rect(term_rect.shrink(2.0));

    let mono_title = FontId::monospace(if compact { 11.5 } else { 13.5 });
    let mono_row = FontId::monospace(if compact { 10.5 } else { 12.5 });
    let mono_small = FontId::monospace(if compact { 9.5 } else { 10.5 });
    let mut cursor_y = term_rect.top() + if compact { 8.0 } else { 12.0 };

    // 3. Optional branding / version header.
    let header_text = if cfg.hide_version {
        cfg.title.trim().to_owned()
    } else if cfg.title.trim().is_empty() {
        "Limine 12.11.3".to_owned()
    } else {
        format!("{} - Limine 12.11.3", cfg.title.trim())
    };
    if !header_text.is_empty() {
        term_painter.text(
            pos2(term_rect.center().x, cursor_y),
            egui::Align2::CENTER_TOP,
            header_text,
            mono_title,
            brand_col,
        );
        cursor_y += if compact { 18.0 } else { 24.0 };
    }

    // 4. Live boot entries in user's Zone 2 order.
    let entries: Vec<String> = if !cfg.entry_order.is_empty() {
        cfg.entry_order
            .iter()
            .map(|k| format!("Linux {k}"))
            .collect()
    } else if !model.installed_non_eac_kernels.is_empty() {
        model
            .installed_non_eac_kernels
            .iter()
            .map(|k| format!("Linux {k}"))
            .collect()
    } else {
        vec![
            "Linux 7.3.7+deb14-amd64".to_owned(),
            "Linux 7.3.7-2-cachyos-bore".to_owned(),
        ]
    };

    let mut rows: Vec<(String, bool)> = vec![("+ Debian Linux".to_owned(), false)];
    for e in entries.iter().take(4) {
        rows.push((format!("  |- {e}"), true));
    }
    if cfg.snapper_depth > 0 {
        rows.push((
            format!("  `- Snapshots ({}, up to {})", cfg.snapper_policy, cfg.snapper_depth),
            true,
        ));
    }

    let selectable_count = rows.iter().filter(|(_, sel)| *sel).count().max(1);
    if state.preview_selected_idx >= selectable_count {
        state.preview_selected_idx = 0;
    }

    let row_h = if compact { 19.0 } else { 22.0 };
    let mut sel_seen = 0usize;
    let click_pos: Option<Pos2> = if response.clicked() {
        response.interact_pointer_pos()
    } else {
        None
    };

    for (label, selectable) in &rows {
        if cursor_y + row_h > term_rect.bottom() - 24.0 {
            break;
        }
        let row_rect = Rect::from_min_max(
            pos2(term_rect.left() + 8.0, cursor_y),
            pos2(term_rect.right() - 8.0, cursor_y + row_h),
        );
        let is_selected = *selectable && sel_seen == state.preview_selected_idx;
        if *selectable {
            if let Some(pos) = click_pos
                && row_rect.contains(pos)
            {
                state.preview_selected_idx = sel_seen;
            }
            sel_seen += 1;
        }
        if is_selected {
            term_painter.rect_filled(row_rect, corner(2.0), sel_bg);
        }
        term_painter.text(
            pos2(row_rect.left() + 6.0, row_rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            mono_row.clone(),
            if is_selected { sel_fg } else { text_col },
        );
        cursor_y += row_h + 2.0;
    }

    // 5. Optional footer: timeout + keybinding help.
    let footer_left = if cfg.timeout == 0 {
        "Auto-boot: immediate".to_owned()
    } else if compact {
        format!("Boot in {}s...", cfg.timeout)
    } else {
        format!("Booting selected entry in {}s...", cfg.timeout)
    };
    term_painter.text(
        pos2(term_rect.left() + 10.0, term_rect.bottom() - 11.0),
        egui::Align2::LEFT_CENTER,
        footer_left,
        mono_small.clone(),
        help_col,
    );
    if !cfg.hide_help && width >= 430.0 {
        term_painter.text(
            pos2(term_rect.right() - 10.0, term_rect.bottom() - 11.0),
            egui::Align2::RIGHT_CENTER,
            "Up/Down Select | Enter Boot | E Edit",
            mono_small,
            help_col,
        );
    }

    painter.rect_stroke(
        rect,
        corner(t.r(radius::MD)),
        Stroke::new(t.line, t.border),
        StrokeKind::Inside,
    );
}

fn show_limine_customizer_card(
    ui: &mut Ui,
    model: &BootloaderOverviewModel,
    state: &mut LimineCustomizerState,
    can_write: bool,
    t: &Tokens,
) -> Option<BootloaderViewAction> {
    let mut action = None;
    state.reconcile_entry_order(&model.installed_non_eac_kernels);

    widgets::card(ui, widgets::pad(), radius::LG, |ui| {
        ui.spacing_mut().item_spacing.y = space::MD;

        // Card Header
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::LG;
            widgets::tile(ui, Icon::Layers, Tone::Neutral, false, size::TILE);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(ui, "Limine boot menu customizer", Txt::Title, t.text);
                    if state.is_dirty() {
                        widgets::badge(ui, "Unsaved changes", Tone::Warn, None);
                    }
                });
                widgets::label(
                    ui,
                    "Zone 1 edits menu look, colors, and kernel flags. Zone 2 controls boot order while keeping paths and BLAKE2b-512 hashes locked.",
                    Txt::Small,
                    t.text_muted,
                );
            });
        });

        // Live Boot Menu Preview
        paint_limine_live_preview(ui, model, state, t);
        if let Some(note) = &state.wallpaper_preview_note {
            widgets::label(ui, note, Txt::Small, t.text_muted);
        }

        // Zone 1 Tab Strip
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::SM;
            for (tab, label) in [
                (LimineCustomizerTab::Appearance, "Appearance & colors"),
                (LimineCustomizerTab::KernelParams, "Kernel parameters"),
                (LimineCustomizerTab::Snapshots, "Snapshots"),
            ] {
                let active = state.active_tab == tab;
                let kind = if active { Kind::Normal } else { Kind::Ghost };
                if widgets::button(ui, label, None, kind, Size::Small).clicked() {
                    state.active_tab = tab;
                }
            }
        });

        ui.separator();

        // Zone 1 Content
        let narrow = ui.available_width() < 680.0;
        match state.active_tab {
            LimineCustomizerTab::Appearance => {
                let draw_title_block = |ui: &mut Ui, state: &mut LimineCustomizerState| {
                    ui.spacing_mut().item_spacing.y = space::SM;
                    widgets::label(ui, "Menu title", Txt::Label, t.text_muted);
                    let title_in = ui.add_sized(
                        [ui.available_width().max(140.0), size::CONTROL],
                        egui::TextEdit::singleline(&mut state.config.title)
                            .hint_text("Debian Linux"),
                    );
                    title_in.widget_info(|| {
                        WidgetInfo::labeled(Role::TextInput, true, "Limine menu title")
                    });

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        widgets::label(
                            ui,
                            format!("Timeout: {}s", state.config.timeout),
                            Txt::Label,
                            t.text_muted,
                        );
                        if widgets::button(ui, "-", None, Kind::Ghost, Size::Small)
                            .on_hover_text("Decrease timeout")
                            .clicked()
                            && state.config.timeout > 0
                        {
                            state.config.timeout -= 1;
                        }
                        if widgets::button(ui, "+", None, Kind::Ghost, Size::Small)
                            .on_hover_text("Increase timeout")
                            .clicked()
                            && state.config.timeout < 30
                        {
                            state.config.timeout += 1;
                        }
                    });

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::XS;
                        widgets::label(ui, "Resolution:", Txt::Small, t.text_muted);
                        for res in ["auto", "1920x1080", "2560x1440", "3840x2160"] {
                            let active = state.config.resolution == res;
                            let kind = if active { Kind::Normal } else { Kind::Ghost };
                            if widgets::button(ui, res, None, kind, Size::Small).clicked() {
                                state.config.resolution = res.to_owned();
                            }
                        }
                    });
                };

                let draw_switches_block = |ui: &mut Ui, state: &mut LimineCustomizerState| {
                    ui.spacing_mut().item_spacing.y = space::SM;
                    for (flag, label) in [
                        (&mut state.config.hide_version, "Hide Limine version banner"),
                        (&mut state.config.hide_help, "Hide keybinding help bar"),
                        (&mut state.config.terse, "Quiet boot loading (terse)"),
                        (&mut state.config.remember_last_entry, "Remember last booted entry"),
                    ] {
                        ui.horizontal_wrapped(|ui| {
                            let _ = paint::switch(ui, flag, label);
                            widgets::label(ui, label, Txt::Small, t.text);
                        });
                    }
                };

                if narrow {
                    draw_title_block(ui, state);
                    ui.add_space(space::XS);
                    draw_switches_block(ui, state);
                } else {
                    ui.columns(2, |cols| {
                        draw_title_block(&mut cols[0], state);
                        draw_switches_block(&mut cols[1], state);
                    });
                }

                ui.add_space(space::XS);

                // Wallpaper row
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::XS;
                    widgets::label(
                        ui,
                        "Wallpaper image (PNG, BMP, or JPEG - automatically copied & BLAKE2b hashed on Apply)",
                        Txt::Label,
                        t.text_muted,
                    );
                    let wp_hint = state
                        .config
                        .wallpaper_rel
                        .as_deref()
                        .unwrap_or("/usr/share/backgrounds/.../wallpaper.png")
                        .to_owned();
                    let clear_wp = |state: &mut LimineCustomizerState| {
                        state.local_wallpaper_path.clear();
                        state.config.wallpaper_rel = None;
                        state.wallpaper_texture = None;
                        state.wallpaper_loaded_key.clear();
                        state.wallpaper_preview_note = None;
                    };
                    if ui.available_width() < 420.0 {
                        let wp_in = ui.add_sized(
                            [ui.available_width().max(140.0), size::CONTROL],
                            egui::TextEdit::singleline(&mut state.local_wallpaper_path)
                                .hint_text(wp_hint),
                        );
                        wp_in.widget_info(|| {
                            WidgetInfo::labeled(Role::TextInput, true, "Limine wallpaper path")
                        });
                        if widgets::button(ui, "Clear", None, Kind::Ghost, Size::Small).clicked() {
                            clear_wp(state);
                        }
                    } else {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = space::SM;
                            let wp_w = (ui.available_width() - 88.0).max(120.0);
                            let wp_in = ui.add_sized(
                                [wp_w, size::CONTROL],
                                egui::TextEdit::singleline(&mut state.local_wallpaper_path)
                                    .hint_text(wp_hint),
                            );
                            wp_in.widget_info(|| {
                                WidgetInfo::labeled(Role::TextInput, true, "Limine wallpaper path")
                            });
                            if widgets::button(ui, "Clear", None, Kind::Ghost, Size::Small)
                                .clicked()
                            {
                                clear_wp(state);
                            }
                        });
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::XS;
                        widgets::label(ui, "Wallpaper layout:", Txt::Small, t.text_muted);
                        for (val, lbl) in [
                            ("stretched", "Stretched"),
                            ("centered", "Centered"),
                            ("tiled", "Tiled"),
                        ] {
                            let active = state.config.wallpaper_style == val;
                            let kind = if active { Kind::Normal } else { Kind::Ghost };
                            if widgets::button(ui, lbl, None, kind, Size::Small).clicked() {
                                state.config.wallpaper_style = val.to_owned();
                            }
                        }
                    });
                });

                ui.add_space(space::XS);

                // Color Manager
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = space::SM;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        widgets::label(ui, "Color presets:", Txt::Label, t.text_muted);
                        for preset in paint::LIMINE_COLOR_PRESETS {
                            if widgets::button(ui, preset.label, None, Kind::Ghost, Size::Small)
                                .clicked()
                            {
                                state.config.backdrop = preset.backdrop.to_owned();
                                state.config.term_background = preset.term_background.to_owned();
                                state.config.term_foreground = preset.term_foreground.to_owned();
                                state.config.term_foreground_bright =
                                    preset.term_foreground_bright.to_owned();
                                state.config.term_background_bright =
                                    preset.term_background_bright.to_owned();
                                state.config.branding_color = preset.branding_color.to_owned();
                                state.config.help_color = preset.help_color.to_owned();
                                state.config.term_background_alpha = preset.term_background_alpha;
                            }
                        }
                    });

                    let pill_w = if ui.available_width() < 440.0 {
                        (ui.available_width() / 2.0 - 8.0).clamp(112.0, 146.0)
                    } else {
                        142.0
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        ui.spacing_mut().item_spacing.y = space::XS;
                        for field in [
                            LimineColorField::Backdrop,
                            LimineColorField::TermBg,
                            LimineColorField::TermFg,
                            LimineColorField::SelectedFg,
                            LimineColorField::SelectedBg,
                            LimineColorField::Branding,
                            LimineColorField::Help,
                        ] {
                            let label = limine_color_field_label(field);
                            let hex = limine_color_field_hex_mut(&mut state.config, field).clone();
                            let swatch_col = paint::parse_hex_color(&hex, 255);
                            let is_open = state.active_color_field == Some(field);
                            let (btn_rect, resp) =
                                ui.allocate_exact_size(vec2(pill_w, 28.0), Sense::click());
                            resp.widget_info(|| {
                                WidgetInfo::labeled(
                                    Role::Button,
                                    true,
                                    format!("Edit {label} color"),
                                )
                            });
                            if ui.is_rect_visible(btn_rect) {
                                let p = ui.painter().with_clip_rect(btn_rect);
                                let edge = if is_open { t.accent } else { t.border };
                                let fill = if is_open {
                                    t.accent_soft
                                } else if resp.hovered() {
                                    t.raised
                                } else {
                                    t.surface
                                };
                                p.rect(
                                    btn_rect,
                                    corner(t.r(radius::SM)),
                                    fill,
                                    Stroke::new(t.line, edge),
                                    StrokeKind::Inside,
                                );
                                let sw_rect = Rect::from_min_size(
                                    pos2(btn_rect.left() + 6.0, btn_rect.center().y - 7.0),
                                    vec2(14.0, 14.0),
                                );
                                p.rect(
                                    sw_rect,
                                    corner(3.0),
                                    swatch_col,
                                    Stroke::new(1.0, t.border),
                                    StrokeKind::Inside,
                                );
                                p.text(
                                    pos2(sw_rect.right() + 7.0, btn_rect.center().y),
                                    egui::Align2::LEFT_CENTER,
                                    label,
                                    FontId::proportional(12.0),
                                    t.text,
                                );
                            }
                            if resp.clicked() {
                                state.active_color_field = if is_open { None } else { Some(field) };
                            }
                        }
                    });

                    if let Some(field) = state.active_color_field {
                        let label = limine_color_field_label(field);
                        let hex_ref = limine_color_field_hex_mut(&mut state.config, field);
                        let mut col = paint::parse_hex_color(hex_ref, 255);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = space::MD;
                            widgets::label(
                                ui,
                                format!("Editing {label}: #{hex_ref}"),
                                Txt::Mono,
                                t.text,
                            );
                            if widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_DONE), None, Kind::Ghost, Size::Small).clicked()
                            {
                                state.active_color_field = None;
                            }
                        });
                        if egui::color_picker::color_picker_color32(
                            ui,
                            &mut col,
                            egui::color_picker::Alpha::Opaque,
                        ) {
                            *hex_ref = paint::color_to_hex(col);
                        }
                    }

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::MD;
                        widgets::label(
                            ui,
                            format!(
                                "Text panel opacity: {}%",
                                state.config.term_background_alpha
                            ),
                            Txt::Small,
                            t.text_muted,
                        );
                        ui.spacing_mut().slider_width =
                            (ui.available_width() - 180.0).clamp(110.0, 220.0);
                        let slider = ui.add(
                            egui::Slider::new(&mut state.config.term_background_alpha, 0..=100)
                                .show_value(false)
                                .trailing_fill(true),
                        );
                        slider.widget_info(|| {
                            WidgetInfo::labeled(Role::Slider, true, "Limine panel opacity")
                        });
                    });
                });
            }
            LimineCustomizerTab::KernelParams => {
                widgets::label(
                    ui,
                    "Base root=UUID=... and subvolume flags are locked automatically. Toggle safe extra flags below:",
                    Txt::Small,
                    t.text_muted,
                );
                let draw_preset = |ui: &mut Ui,
                                   state: &mut LimineCustomizerState,
                                   preset: grub::CmdlinePresetId| {
                    let active = grub::preset_active(&state.config.cmdline_extra, preset);
                    let mut val = active;
                    let sw_label = format!("Limine: {}", preset.label());
                    ui.horizontal(|ui| {
                        let sw = paint::switch(ui, &mut val, &sw_label);
                        if sw.changed() {
                            state.config.cmdline_extra = grub::toggle_preset(
                                &state.config.cmdline_extra,
                                preset,
                                val,
                            );
                        }
                        ui.vertical(|ui| {
                            widgets::label(ui, preset.label(), Txt::Small, t.text);
                            widgets::label(
                                ui,
                                preset.tokens().join(" "),
                                Txt::Mono,
                                t.text_muted,
                            );
                        });
                    });
                };
                if narrow {
                    for preset in grub::CmdlinePresetId::ALL {
                        draw_preset(ui, state, preset);
                    }
                } else {
                    for pair in grub::CmdlinePresetId::ALL.chunks(2) {
                        ui.columns(2, |cols| {
                            for (col, preset) in cols.iter_mut().zip(pair.iter().copied()) {
                                draw_preset(col, state, preset);
                            }
                        });
                    }
                }
                widgets::label(ui, "Custom Limine kernel parameters", Txt::Label, t.text_muted);
                let extra_in = ui.add_sized(
                    [ui.available_width().max(140.0), size::CONTROL],
                    egui::TextEdit::singleline(&mut state.config.cmdline_extra)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. quiet splash nowatchdog"),
                );
                extra_in.widget_info(|| {
                    WidgetInfo::labeled(Role::TextInput, true, "Limine custom kernel parameters")
                });
                if !state.config.cmdline_extra.trim().is_empty()
                    && let Err(msg) = grub::parse_and_validate_cmdline(&state.config.cmdline_extra)
                {
                    widgets::notice(ui, Tone::Bad, Icon::Bug, |ui| {
                        widgets::label(ui, msg, Txt::Small, t.text);
                    });
                }
            }
            LimineCustomizerTab::Snapshots => {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::SM;
                    widgets::label(ui, "Snapshot policy:", Txt::Label, t.text_muted);
                    for pol in ["important", "daily", "recent"] {
                        let active = state.config.snapper_policy == pol;
                        let kind = if active { Kind::Normal } else { Kind::Ghost };
                        if widgets::button(ui, pol, None, kind, Size::Small).clicked() {
                            state.config.snapper_policy = pol.to_owned();
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    widgets::label(
                        ui,
                        format!("Max boot menu snapshots: {}", state.config.snapper_depth),
                        Txt::Small,
                        t.text_muted,
                    );
                    ui.spacing_mut().slider_width =
                        (ui.available_width() - 210.0).clamp(110.0, 220.0);
                    let slider = ui.add(
                        egui::Slider::new(&mut state.config.snapper_depth, 0..=15)
                            .show_value(false)
                            .trailing_fill(true),
                    );
                    slider.widget_info(|| {
                        WidgetInfo::labeled(Role::Slider, true, "Limine Snapper snapshot depth")
                    });
                });
            }
        }

        ui.separator();

        // Zone 2: Boot Entry Order (Drag-and-drop + Up/Down)
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS;
            widgets::label(
                ui,
                "Zone 2 - Boot entry order (drag or use Up/Down; paths & BLAKE2b hashes stay locked)",
                Txt::Label,
                t.text,
            );
            if state.config.entry_order.is_empty() {
                widgets::label(
                    ui,
                    "No non-EAC kernels detected yet; installed kernels will appear here automatically.",
                    Txt::Small,
                    t.text_muted,
                );
            } else {
                let len = state.config.entry_order.len();
                let mut swap_op: Option<(usize, usize)> = None;
                let mut drag_drop_target: Option<usize> = None;
                let row_avail = ui.available_width();
                let drag_w = (row_avail - 210.0).clamp(140.0, 320.0);

                for idx in 0..len {
                    let rel = state.config.entry_order[idx].clone();
                    let row_res = ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        let tag = if idx == 0 { "Default" } else { "Fallback" };
                        widgets::badge(
                            ui,
                            tag,
                            if idx == 0 { Tone::Info } else { Tone::Neutral },
                            None,
                        );
                        let (drag_rect, drag_resp) =
                            ui.allocate_exact_size(vec2(drag_w, 26.0), Sense::click_and_drag());
                        drag_resp.widget_info(|| {
                            WidgetInfo::labeled(
                                Role::Button,
                                true,
                                format!("Drag boot entry {rel}"),
                            )
                        });
                        if ui.is_rect_visible(drag_rect) {
                            let is_dragged = state.drag_source_idx == Some(idx);
                            let fill = if is_dragged { t.accent_soft } else { t.surface };
                            let edge = if is_dragged || drag_resp.hovered() {
                                t.accent
                            } else {
                                t.border
                            };
                            let dp = ui.painter().with_clip_rect(drag_rect);
                            dp.rect(
                                drag_rect,
                                corner(t.r(radius::SM)),
                                fill,
                                Stroke::new(t.line, edge),
                                StrokeKind::Inside,
                            );
                            dp.text(
                                pos2(drag_rect.left() + 8.0, drag_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                format!(":: Linux {rel}"),
                                FontId::monospace(12.0),
                                t.text,
                            );
                        }
                        if drag_resp.drag_started() {
                            state.drag_source_idx = Some(idx);
                        }
                        if state.drag_source_idx.is_some() && drag_resp.hovered() {
                            drag_drop_target = Some(idx);
                        }

                        ui.add_enabled_ui(idx > 0, |ui| {
                            let up = widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_UP), None, Kind::Ghost, Size::Small);
                            up.widget_info(|| {
                                WidgetInfo::labeled(
                                    Role::Button,
                                    idx > 0,
                                    format!("Move {rel} up"),
                                )
                            });
                            if up.clicked() {
                                swap_op = Some((idx, idx - 1));
                            }
                        });
                        ui.add_enabled_ui(idx + 1 < len, |ui| {
                            let dn = widgets::button(ui, crate::tr(ui, Key::GUI_COMMON_DOWN), None, Kind::Ghost, Size::Small);
                            dn.widget_info(|| {
                                WidgetInfo::labeled(
                                    Role::Button,
                                    idx + 1 < len,
                                    format!("Move {rel} down"),
                                )
                            });
                            if dn.clicked() {
                                swap_op = Some((idx, idx + 1));
                            }
                        });
                    });
                    let _ = row_res;
                }

                if let Some((a, b)) = swap_op {
                    state.config.entry_order.swap(a, b);
                } else if let (Some(src), Some(dst)) = (state.drag_source_idx, drag_drop_target)
                    && src != dst
                {
                    let item = state.config.entry_order.remove(src);
                    state.config.entry_order.insert(dst, item);
                    state.drag_source_idx = Some(dst);
                }
                if ui.input(|i| !i.pointer.primary_down()) {
                    state.drag_source_idx = None;
                }
            }
            widgets::label(
                ui,
                "EAC kernel stays isolated on EFI/cachyos-eac (never mixed into Limine).",
                Txt::Small,
                t.text_muted,
            );
        });

        ui.separator();

        // Action Bar: Check BLAKE2B (+ glowing Limine Update on error) | Restore defaults | Apply
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = space::MD;

            // Stateful Check BLAKE2B button
            let (hash_label, hash_fill, hash_edge, hash_ink, hash_enabled) = match &state.hash_state
            {
                LimineHashCheckUiState::Idle => {
                    ("Check BLAKE2B", t.surface, t.border, t.text, true)
                }
                LimineHashCheckUiState::Checking => {
                    ("Checking BLAKE2B...", t.surface, t.border, t.text_muted, false)
                }
                LimineHashCheckUiState::Ok(_) => {
                    ("BLAKE2B OK", t.success_soft, t.success, t.success, true)
                }
                LimineHashCheckUiState::Error(_) => {
                    ("BLAKE2B NOT OK", t.danger_soft, t.danger, t.danger, true)
                }
            };
            ui.add_enabled_ui(hash_enabled, |ui| {
                let galley = ui.painter().layout_no_wrap(
                    hash_label.to_owned(),
                    FontId::proportional(13.0),
                    hash_ink,
                );
                let sz = vec2(galley.size().x + 24.0, size::CONTROL);
                let (r_rect, resp) = ui.allocate_exact_size(sz, Sense::click());
                resp.widget_info(|| WidgetInfo::labeled(Role::Button, hash_enabled, hash_label));
                if ui.is_rect_visible(r_rect) {
                    ui.painter().rect(
                        r_rect,
                        corner(t.r(radius::MD)),
                        hash_fill,
                        Stroke::new(t.line, hash_edge),
                        StrokeKind::Inside,
                    );
                    ui.painter()
                        .galley(r_rect.center() - galley.size() / 2.0, galley, hash_ink);
                }
                if resp.clicked() {
                    state.hash_state = LimineHashCheckUiState::Checking;
                    action = Some(BootloaderViewAction::CheckLimineBlake2b);
                }
            });

            // Breathing "Limine Update" fix button when BLAKE2B check fails
            if matches!(state.hash_state, LimineHashCheckUiState::Error(_)) {
                ui.add_enabled_ui(can_write, |ui| {
                    let time_secs = ui.input(|i| i.time);
                    let (halo, stroke) = paint::breathing_accent_stroke(t.accent, time_secs);
                    let lbl = "Limine Update";
                    let galley = ui.painter().layout_no_wrap(
                        lbl.to_owned(),
                        FontId::proportional(13.0),
                        t.text,
                    );
                    let sz = vec2(galley.size().x + 26.0, size::CONTROL);
                    let (r_rect, resp) = ui.allocate_exact_size(sz, Sense::click());
                    resp.widget_info(|| WidgetInfo::labeled(Role::Button, can_write, lbl));
                    if ui.is_rect_visible(r_rect) {
                        ui.painter().rect_stroke(
                            r_rect.expand(2.0),
                            corner(t.r(radius::MD) + 2.0),
                            Stroke::new(3.0, halo),
                            StrokeKind::Outside,
                        );
                        ui.painter().rect(
                            r_rect,
                            corner(t.r(radius::MD)),
                            t.accent_soft,
                            stroke,
                            StrokeKind::Inside,
                        );
                        ui.painter()
                            .galley(r_rect.center() - galley.size() / 2.0, galley, t.text);
                    }
                    // Gentle 20fps pulse only while error repair button is visible.
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(50));
                    if resp.clicked() {
                        action = Some(BootloaderViewAction::SyncLimine);
                    }
                });
            }

            if widgets::button(ui, crate::tr(ui, Key::GUI_BL_RESTORE_DEFAULTS), None, Kind::Ghost, Size::Small).clicked() {
                let order = state.config.entry_order.clone();
                state.config = LimineZone1Config::default();
                state.config.entry_order = order;
                state.local_wallpaper_path.clear();
                state.wallpaper_texture = None;
                state.wallpaper_loaded_key.clear();
                state.wallpaper_preview_note = None;
            }
        });

        match &state.hash_state {
            LimineHashCheckUiState::Ok(msg) | LimineHashCheckUiState::Error(msg)
                if !msg.is_empty() =>
            {
                widgets::label(ui, msg, Txt::Small, t.text_muted);
            }
            _ => {}
        }

        widgets::label(
            ui,
            "Terminal: sudo debian-update hash-check  |  sudo debian-update limine-edit  |  sudo debian-update limine-update",
            Txt::Mono,
            t.text_muted,
        );
    });

    action
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::limine::{EspInfo, LIMINE_SBCTL_OPEN, LIMINE_WRITE_OPEN};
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

    fn healthy_mode1_model() -> BootloaderOverviewModel {
        BootloaderOverviewModel {
            esp: EspProbe::Present(EspInfo {
                mount_point: PathBuf::from("/boot/efi"),
                device: "/dev/nvme0n1p1".to_owned(),
                fs_type: "vfat".to_owned(),
                total_mb: Some(1024),
                free_mb: Some(720),
                capacity_tier: Some(EspCapacityTier::Optimal1GiBPlus),
            }),
            esp_total_mb: Some(1024),
            esp_free_mb: Some(720),
            grub_present: true,
            grub_entry_count: 4,
            grub_cmdline_default: "quiet splash".to_owned(),
            grub_cmdline_linux: String::new(),
            grub_drop_in_present: false,
            limine_deployed: true,
            limine_enabled: true,
            signer_mode: SignerMode::ShimMok,
            secure_boot_enabled: true,
            mok_enrolled: true,
            shadowing_menus: Vec::new(),
            overlay_lock: OverlayBootLock::WritableRoot,
            snapper_policy: "auto".to_owned(),
            snapper_depth: 5,
            dual_verdict_summary: "DualLoaderBootReady: GRUB + Limine verified".to_owned(),
            dracut_installed: true,
            eac: None,
            limine_zone1: LimineZone1Config::default(),
            installed_non_eac_kernels: vec![
                "7.3.7+deb14-amd64".to_owned(),
                "7.3.7-2-cachyos-bore".to_owned(),
            ],
            sdboot_deployed: false,
            sdboot_active: false,
            sdboot_profile: SdBootProfile::StandardShim,
            sdboot_config: SdBootConfig::default(),
            sdboot_entry_count: 0,
            sdboot_loader_conf_present: false,
            sdboot_dracut_overlay: InitramfsOverlaySupport::DracutOverlayfs,
            sdboot_installed_kernels: vec![
                "7.3.7+deb14-amd64".to_owned(),
                "7.3.7-2-cachyos-bore".to_owned(),
                "7.3.7-2-cachyos-eac".to_owned(),
            ],
            refind_deployed: false,
            refind_active: false,
            refind_btrfs_driver: true,
            refind_eac_hidden: true,
            refind_signed_ok: Some(true),
            refind_config: RefindConfig::default(),
            refind_installed_kernels: vec![
                "7.3.7+deb14-amd64".to_owned(),
                "7.3.7-2-cachyos-bore".to_owned(),
            ],
        }
    }

    #[test]
    fn healthy_grub_limine_mode1_coexistence_renders_and_dispatches_actions() {
        const { assert!(LIMINE_WRITE_OPEN) };
        const { assert!(LIMINE_SBCTL_OPEN) };

        let model = healthy_mode1_model();
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(BootloaderViewAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);

        let mut h = Harness::builder()
            .with_size([960.0, 960.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view(ui, &model);
                if act != BootloaderViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label_contains("/EFI/debian and /boot/grub")
                .is_some()
        );
        for forbidden in [
            "LIMINE_WRITE_OPEN",
            "LIMINE_SBCTL_OPEN",
            "GRUB_WRITE_OPEN",
            "Gate closed",
        ] {
            assert!(
                h.query_by_label_contains(forbidden).is_none(),
                "developer gate jargon '{forbidden}' must not appear in bootloader view"
            );
        }
        assert!(
            h.query_by_role_and_label(Role::Label, "Mode 1: Debian shim + MOK (Recommended)")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "ESP optimal (1 GiB+)")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(
                Role::Button,
                "Set up sbctl (Mode 2, Setup Mode + --microsoft)"
            )
            .is_none(),
            "Mode 2 sbctl opt-in must stay tucked inside collapsed Details by default"
        );

        h.get_by_role_and_label(Role::Button, "Test Limine once (BootNext)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::DeployLimineTestOnce
        );

        h.get_by_role_and_label(Role::Button, "Sync Limine menu")
            .click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::SyncLimine);

        h.get_by_role_and_label(Role::Button, "Sync Snapper entries")
            .click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::SyncSnapper);

        h.get_by_role_and_label(Role::Button, "Rollback to GRUB")
            .click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::RollbackToGrub);

        h.get_by_role_and_label(Role::Button, "Details").click();
        h.run();
        assert!(
            h.query_by_label_contains("DualLoaderBootReady: GRUB + Limine verified")
                .is_some()
        );
        h.get_by_role_and_label(
            Role::Button,
            "Set up sbctl (Mode 2, Setup Mode + --microsoft)",
        )
        .click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::SetupSbctl);
    }

    #[test]
    fn small_esp_under_256_mib_refuses_deploy_but_keeps_rollback_clear() {
        let mut model = healthy_mode1_model();
        model.esp = EspProbe::Present(EspInfo {
            mount_point: PathBuf::from("/boot/efi"),
            device: "/dev/sda1".to_owned(),
            fs_type: "vfat".to_owned(),
            total_mb: Some(128),
            free_mb: Some(64),
            capacity_tier: Some(EspCapacityTier::RefuseUnder256MiB),
        });
        model.esp_total_mb = Some(128);
        model.esp_free_mb = Some(64);

        let last_action = std::rc::Rc::new(std::cell::RefCell::new(BootloaderViewAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);

        let mut h = Harness::builder()
            .with_size([960.0, 960.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view(ui, &model);
                if act != BootloaderViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_role_and_label(Role::Label, "ESP < 256 MiB (refused)")
                .is_some()
        );
        assert!(
            h.query_by_label_contains("ESP capacity is below 256 MiB")
                .is_some()
        );

        let deploy_btn = h.get_by_role_and_label(Role::Button, "Test Limine once (BootNext)");
        assert!(deploy_btn.accesskit_node().is_disabled());

        let sync_btn = h.get_by_role_and_label(Role::Button, "Sync Limine menu");
        assert!(sync_btn.accesskit_node().is_disabled());

        let rollback_btn = h.get_by_role_and_label(Role::Button, "Rollback to GRUB");
        assert!(!rollback_btn.accesskit_node().is_disabled());
        rollback_btn.click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::RollbackToGrub);
    }

    #[test]
    fn liveos_overlay_lock_disables_all_write_actions_and_warns() {
        let mut model = healthy_mode1_model();
        model.overlay_lock = OverlayBootLock::EphemeralOverlay {
            source: "LiveOS_rootfs".to_owned(),
            snapshot_id: Some(7),
        };
        model.shadowing_menus = vec!["EFI/BOOT/limine.conf".to_owned()];

        let mut h = Harness::builder()
            .with_size([960.0, 1080.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view(ui, &model);
                assert_eq!(act, BootloaderViewAction::None);
            });
        h.run();
        assert_all_controls_named(&h);

        assert!(
            h.query_by_label("Live or snapshot session active - bootloader changes paused")
                .is_some()
        );
        assert!(h.query_by_label_contains("LiveOS_rootfs").is_some());
        assert!(h.query_by_label_contains("EFI/BOOT/limine.conf").is_some());

        for label in [
            "Test Limine once (BootNext)",
            "Sync Limine menu",
            "Sync Snapper entries",
            "Rollback to GRUB",
        ] {
            let btn = h.get_by_role_and_label(Role::Button, label);
            assert!(
                btn.accesskit_node().is_disabled(),
                "write button '{label}' must be disabled under LiveOS_rootfs overlay lock"
            );
        }
        // Limine tab must NOT show GRUB boot options.
        assert!(h.query_by_label("GRUB boot options").is_none());
    }

    #[test]
    fn grub_cmdline_preset_toggle_preserves_custom_tokens_and_emits_save_and_reset() {
        const { assert!(grub::GRUB_WRITE_OPEN) };

        let mut model = healthy_mode1_model();
        model.limine_deployed = false;
        model.limine_enabled = false;
        model.grub_cmdline_default = "quiet splash custom.flag=42".to_owned();
        model.grub_cmdline_linux = "console=ttyS0".to_owned();
        model.grub_drop_in_present = true;

        let state = std::rc::Rc::new(std::cell::RefCell::new(
            GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
        ));
        let state_cb = std::rc::Rc::clone(&state);
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(BootloaderViewAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);

        let mut h = Harness::builder()
            .with_size([960.0, 1200.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view_with_cmdline(ui, &model, &mut state_cb.borrow_mut());
                if act != BootloaderViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        // GRUB tab must NOT mix in Limine customizer controls.
        assert!(h.query_by_label("Limine boot menu customizer").is_none());

        // Unmodified state: floating Apply / Discard bar is hidden.
        assert!(h.query_by_role_and_label(Role::Button, "Apply").is_none());
        assert!(h.query_by_role_and_label(Role::Button, "Discard").is_none());

        // Toggle IOMMU Pass-Through preset on: adds token while preserving custom.flag=42.
        h.get_by_role_and_label(Role::CheckBox, "IOMMU Pass-Through")
            .click();
        h.run();
        assert_eq!(state.borrow().draft, "quiet splash custom.flag=42 iommu=pt");
        assert!(h.query_by_label_contains("+iommu=pt").is_some());

        // Expand preview & raw config and verify drop-in preview + read-only GRUB_CMDLINE_LINUX.
        h.get_by_role_and_label(Role::Button, "Preview & raw config")
            .click();
        h.run();
        assert!(
            h.query_by_label_contains("GRUB_CMDLINE_LINUX_DEFAULT=")
                .is_some()
        );
        assert!(h.query_by_label_contains("console=ttyS0").is_some());

        // Floating Apply emits normalized validated cmdline.
        let apply_btn = h.get_by_role_and_label(Role::Button, "Apply");
        assert!(!apply_btn.accesskit_node().is_disabled());
        apply_btn.click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::SaveGrubCmdline(
                "quiet splash custom.flag=42 iommu=pt".to_owned()
            )
        );

        // Toggle IOMMU Pass-Through back off via switch, then test floating Discard from a dirty edit.
        h.get_by_role_and_label(Role::CheckBox, "IOMMU Pass-Through")
            .click();
        h.run();
        assert_eq!(state.borrow().draft, "quiet splash custom.flag=42");

        h.get_by_role_and_label(Role::CheckBox, "Disable Watchdog")
            .click();
        h.run();
        assert_eq!(
            state.borrow().draft,
            "quiet splash custom.flag=42 nowatchdog"
        );

        h.get_by_role_and_label(Role::Button, "Discard").click();
        h.run();
        assert_eq!(state.borrow().draft, "quiet splash custom.flag=42");
        assert!(!state.borrow().is_dirty());
        assert!(h.query_by_role_and_label(Role::Button, "Apply").is_none());
    }

    #[test]
    fn grub_cmdline_rejects_metacharacters_and_boot_critical_tokens() {
        for bad_draft in ["quiet ;reboot", "quiet root=/dev/sda1"] {
            let mut model = healthy_mode1_model();
            model.limine_deployed = false;
            model.limine_enabled = false;
            let state = std::rc::Rc::new(std::cell::RefCell::new(GrubCmdlineEditorState {
                draft: bad_draft.to_owned(),
                original: "quiet splash".to_owned(),
            }));
            let state_cb = std::rc::Rc::clone(&state);

            let mut h = Harness::builder()
                .with_size([960.0, 1200.0])
                .build_ui(move |ui| {
                    let act =
                        show_bootloader_view_with_cmdline(ui, &model, &mut state_cb.borrow_mut());
                    assert_eq!(act, BootloaderViewAction::None);
                });
            h.run();
            assert_all_controls_named(&h);

            let apply_btn = h.get_by_role_and_label(Role::Button, "Apply");
            assert!(
                apply_btn.accesskit_node().is_disabled(),
                "Floating Apply must be disabled for invalid draft '{bad_draft}'"
            );
            let err_msg = grub::parse_and_validate_cmdline(bad_draft)
                .expect_err("expected validation failure");
            assert!(
                h.query_by_label_contains(&err_msg).is_some(),
                "expected inline error '{err_msg}' for '{bad_draft}'"
            );
        }
    }

    #[test]
    fn limine_guided_wizard_steps_through_precheck_plan_deploy_confirm_and_rollback() {
        let model = healthy_mode1_model();
        let i18n = I18n::new("en");
        let cmdline = std::rc::Rc::new(std::cell::RefCell::new(
            GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
        ));
        let wizard = std::rc::Rc::new(std::cell::RefCell::new(LimineWizardState {
            step: LimineWizardStep::PreCheck,
            limine_bin_present: true,
            sbctl_bin_present: true,
            setup_mode_active: Some(true),
        }));
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(BootloaderViewAction::None));

        let cmdline_cb = std::rc::Rc::clone(&cmdline);
        let wizard_cb = std::rc::Rc::clone(&wizard);
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let i18n_cb = i18n.clone();

        let mut h = Harness::builder()
            .with_size([960.0, 2400.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view_with_wizard(
                    ui,
                    &model,
                    &mut cmdline_cb.borrow_mut(),
                    &mut wizard_cb.borrow_mut(),
                    &i18n_cb,
                );
                if act != BootloaderViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        // Step 1: Pre-check visible -> click Continue to plan -> Step 2.
        assert!(h.query_by_label_contains("Limine guided setup").is_some());
        h.get_by_role_and_label(Role::Button, "Continue to plan")
            .click();
        h.run();
        assert_eq!(wizard.borrow().step, LimineWizardStep::PlanVerify);
        assert!(h.query_by_label_contains("limine enroll-config <128-hex>").is_some());
        assert!(h.query_by_label_contains("sbctl --microsoft --custom").is_some());

        // Step 2 -> Step 3 (Deploy & Test Once).
        h.get_by_role_and_label(Role::Button, "Continue to deploy")
            .click();
        h.run();
        assert_eq!(wizard.borrow().step, LimineWizardStep::DeployTestOnce);
        h.get_by_role_and_label(Role::Button, "Start trial boot with Limine (BootNext)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::DeployLimineTestOnce
        );

        // Step 3 -> Step 4 (Confirm & Lock In).
        h.get_by_role_and_label(Role::Button, "Next: Confirm & lock in")
            .click();
        h.run();
        assert_eq!(wizard.borrow().step, LimineWizardStep::ConfirmLockIn);
        h.get_by_role_and_label(Role::Button, "Make Limine default (keep GRUB as #2)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::DeployLiminePermanent
        );

        // Discreet rollback escape hatch works from wizard footer.
        h.get_by_role_and_label(Role::Button, "Restore GRUB default")
            .click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::RollbackToGrub);
    }

    #[test]
    fn limine_customizer_reorders_zone2_checks_blake2b_shows_limine_update_and_applies() {
        let model = healthy_mode1_model();
        let i18n = I18n::new("en");
        let cmdline = std::rc::Rc::new(std::cell::RefCell::new(
            GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
        ));
        let wizard = std::rc::Rc::new(std::cell::RefCell::new(LimineWizardState::default()));
        let mut init_cust = LimineCustomizerState::from_config(model.limine_zone1.clone());
        init_cust.reconcile_entry_order(&model.installed_non_eac_kernels);
        let customizer = std::rc::Rc::new(std::cell::RefCell::new(init_cust));
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(BootloaderViewAction::None));

        let cmdline_cb = std::rc::Rc::clone(&cmdline);
        let wizard_cb = std::rc::Rc::clone(&wizard);
        let customizer_cb = std::rc::Rc::clone(&customizer);
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let i18n_cb = i18n.clone();

        let mut h = Harness::builder()
            .with_size([960.0, 2200.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view_full(
                    ui,
                    &model,
                    &mut cmdline_cb.borrow_mut(),
                    &mut wizard_cb.borrow_mut(),
                    &mut customizer_cb.borrow_mut(),
                    &i18n_cb,
                );
                if act != BootloaderViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();
        assert_all_controls_named(&h);

        // Move second kernel entry up in Zone 2.
        h.get_by_role_and_label(Role::Button, "Move 7.3.7-2-cachyos-bore up")
            .click();
        h.run();
        assert_eq!(
            customizer.borrow().config.entry_order,
            vec![
                "7.3.7-2-cachyos-bore".to_owned(),
                "7.3.7+deb14-amd64".to_owned(),
            ]
        );

        // Click Check BLAKE2B -> emits CheckLimineBlake2b.
        h.get_by_role_and_label(Role::Button, "Check BLAKE2B")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::CheckLimineBlake2b
        );

        // Simulate hash mismatch -> BLAKE2B NOT OK + breathing Limine Update button appears.
        customizer.borrow_mut().hash_state =
            LimineHashCheckUiState::Error("Hash drift on limine.conf".to_owned());
        h.run();
        assert!(
            h.query_by_role_and_label(Role::Button, "BLAKE2B NOT OK")
                .is_some()
        );
        h.get_by_role_and_label(Role::Button, "Limine Update")
            .click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::SyncLimine);

        // Switch to Kernel parameters tab and toggle AMD GPU Overclocking.
        h.get_by_role_and_label(Role::Button, "Kernel parameters")
            .click();
        h.run();
        h.get_by_role_and_label(Role::CheckBox, "Limine: AMD GPU Overdrive")
            .click();
        h.run();
        assert!(grub::preset_active(
            &customizer.borrow().config.cmdline_extra,
            grub::CmdlinePresetId::AmdOverdrive,
        ));

        // Click floating Apply button -> emits ApplyLimineZone1.
        h.get_by_role_and_label(Role::Button, "Apply").click();
        h.run();
        assert!(matches!(
            &*last_action.borrow(),
            BootloaderViewAction::ApplyLimineZone1 { config, .. }
                if grub::preset_active(&config.cmdline_extra, grub::CmdlinePresetId::AmdOverdrive)
        ));

        // Switch to systemd-boot tab -> strictly isolated, zero Limine or GRUB editor controls.
        h.get_by_role_and_label(Role::Button, "systemd-boot")
            .click();
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_label("Limine boot menu customizer").is_none());
        assert!(h.query_by_label("GRUB boot options").is_none());
        assert!(
            h.query_by_role_and_label(Role::Label, "systemd-boot")
                .is_some()
        );
    }

    #[test]
    fn bootloader_page_scales_cleanly_at_full_half_and_quarter_hyprland_splits() {
        let i18n = I18n::new("en");
        for (label, dims) in [
            ("fullscreen", [1920.0_f32, 1080.0_f32]),
            ("half_split", [960.0_f32, 1080.0_f32]),
            ("quarter_split", [480.0_f32, 540.0_f32]),
        ] {
            let mut model = healthy_mode1_model();
            model.limine_deployed = false;
            let cmdline = std::rc::Rc::new(std::cell::RefCell::new(
                GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
            ));
            let wizard = std::rc::Rc::new(std::cell::RefCell::new(LimineWizardState::default()));
            let mut init_cust = LimineCustomizerState::from_config(model.limine_zone1.clone());
            init_cust.sync_from_live(&model.limine_zone1, &model.installed_non_eac_kernels);
            assert!(
                !init_cust.is_dirty(),
                "{label}: fresh sync_from_live must not show Unsaved changes"
            );
            let customizer = std::rc::Rc::new(std::cell::RefCell::new(init_cust));
            let i18n_cb = i18n.clone();

            let mut h = Harness::builder().with_size(dims).build_ui(move |ui| {
                let _ = show_bootloader_view_full(
                    ui,
                    &model,
                    &mut cmdline.borrow_mut(),
                    &mut wizard.borrow_mut(),
                    &mut customizer.borrow_mut(),
                    &i18n_cb,
                );
            });
            h.run();
            assert_all_controls_named(&h);

            // Switch to Limine tab and verify clean responsive rendering across all 3 split sizes.
            h.get_by_role_and_label(Role::Button, "Limine").click();
            h.run();
            assert_all_controls_named(&h);
            assert!(
                h.query_by_role_and_label(Role::Label, "Unsaved changes")
                    .is_none(),
                "{label}: must not show false Unsaved changes badge on initial load"
            );
            assert!(
                h.query_by_role_and_label(Role::Button, "Apply").is_none(),
                "{label}: floating Apply bar must stay hidden while clean"
            );

            // Switch to systemd-boot tab and verify clean responsive rendering across all 3 split sizes.
            h.get_by_role_and_label(Role::Button, "systemd-boot")
                .click();
            h.run();
            assert_all_controls_named(&h);
            assert!(
                h.query_by_role_and_label(Role::Label, "Unsaved changes")
                    .is_none(),
                "{label}: systemd-boot must not show false Unsaved changes badge on initial load"
            );
            assert!(
                h.query_by_role_and_label(Role::Button, "Apply").is_none(),
                "{label}: systemd-boot floating Apply bar must stay hidden while clean"
            );

            // Switch to rEFInd tab and verify clean responsive rendering across all 3 split sizes.
            h.get_by_role_and_label(Role::Button, "rEFInd").click();
            h.run();
            assert_all_controls_named(&h);
            assert!(
                h.query_by_label("Limine boot menu customizer").is_none(),
                "{label}: rEFInd tab must stay strictly isolated from Limine"
            );
            assert!(
                h.query_by_label("systemd-boot menu customizer").is_none(),
                "{label}: rEFInd tab must stay strictly isolated from systemd-boot"
            );
            assert!(
                h.query_by_role_and_label(Role::Label, "Unsaved changes")
                    .is_none(),
                "{label}: rEFInd must not show false Unsaved changes badge on initial load"
            );
            assert!(
                h.query_by_role_and_label(Role::Button, "Apply").is_none(),
                "{label}: rEFInd floating Apply bar must stay hidden while clean"
            );
        }
    }

    #[test]
    fn sdboot_wizard_customizer_check_and_floating_apply_work_end_to_end() {
        let mut model = healthy_mode1_model();
        model.limine_deployed = false;
        model.limine_enabled = false;
        model.sdboot_deployed = false;
        model.sdboot_active = false;
        model.sdboot_dracut_overlay = InitramfsOverlaySupport::InitramfsToolsReadOnly;

        let i18n = I18n::new("en");
        let cmdline = std::rc::Rc::new(std::cell::RefCell::new(
            GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
        ));
        let limine_wizard = std::rc::Rc::new(std::cell::RefCell::new(LimineWizardState::default()));
        let limine_cust = std::rc::Rc::new(std::cell::RefCell::new(
            LimineCustomizerState::from_config(model.limine_zone1.clone()),
        ));
        let sd_wizard = std::rc::Rc::new(std::cell::RefCell::new(SdbootWizardState {
            step: SdbootWizardStep::PreCheck,
            selected_profile: SdBootProfile::StandardShim,
            bootctl_present: true,
            efi_signed_present: true,
            efi_unsigned_present: true,
            cachyos_eac_efi_present: true,
            sbctl_bin_present: true,
            snapper_present: true,
            setup_mode_active: Some(true),
        }));
        let mut init_sd_cust = SdbootCustomizerState::from_config(model.sdboot_config.clone());
        init_sd_cust.reconcile_entry_order(&model.sdboot_installed_kernels);
        let sd_cust = std::rc::Rc::new(std::cell::RefCell::new(init_sd_cust));
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(BootloaderViewAction::None));

        let cmdline_cb = std::rc::Rc::clone(&cmdline);
        let limine_wizard_cb = std::rc::Rc::clone(&limine_wizard);
        let limine_cust_cb = std::rc::Rc::clone(&limine_cust);
        let sd_wizard_cb = std::rc::Rc::clone(&sd_wizard);
        let sd_cust_cb = std::rc::Rc::clone(&sd_cust);
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let i18n_cb = i18n.clone();

        let mut h = Harness::builder()
            .with_size([960.0, 2600.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view_all(
                    ui,
                    &model,
                    &mut cmdline_cb.borrow_mut(),
                    &mut limine_wizard_cb.borrow_mut(),
                    &mut limine_cust_cb.borrow_mut(),
                    &mut sd_wizard_cb.borrow_mut(),
                    &mut sd_cust_cb.borrow_mut(),
                    &i18n_cb,
                );
                if act != BootloaderViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();

        // Switch to systemd-boot tab.
        h.get_by_role_and_label(Role::Button, "systemd-boot")
            .click();
        h.run();
        assert_all_controls_named(&h);

        // Optional 1-click dracut button appears when initramfs-tools is active.
        h.get_by_role_and_label(Role::Button, "Install dracut (optional)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::InstallDracutOptional
        );

        // Step 1 -> Step 2 (Profile selection -> choose EAC + NVIDIA All-in-One Mode 2).
        h.get_by_role_and_label(Role::Button, "Continue to profile")
            .click();
        h.run();
        assert_eq!(sd_wizard.borrow().step, SdbootWizardStep::ChooseProfile);
        h.get_by_role_and_label(Role::Button, "EAC + NVIDIA All-in-One (Mode 2: sbctl)")
            .click();
        h.run();
        assert_eq!(
            sd_wizard.borrow().selected_profile,
            SdBootProfile::UnifiedEacSbctl
        );

        // Step 2 -> Step 3 (Deploy & test once BootNext).
        h.get_by_role_and_label(Role::Button, "Continue to test boot")
            .click();
        h.run();
        h.get_by_role_and_label(Role::Button, "Deploy & test once (BootNext)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::DeploySdbootTestOnce {
                profile: SdBootProfile::UnifiedEacSbctl
            }
        );

        // Step 3 -> Step 4 (Confirm default).
        h.get_by_role_and_label(Role::Button, "Next: Confirm default")
            .click();
        h.run();
        h.get_by_role_and_label(Role::Button, "Make systemd-boot default (keep GRUB #2)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::DeploySdbootPermanent {
                profile: SdBootProfile::UnifiedEacSbctl
            }
        );

        // Zone 2 reorder: move cachyos-bore up.
        h.get_by_role_and_label(Role::Button, "Move systemd-boot 7.3.7-2-cachyos-bore up")
            .click();
        h.run();
        assert_eq!(
            sd_cust.borrow().config.entry_order[0],
            "7.3.7-2-cachyos-bore"
        );

        // Check ESP & Signatures button emits CheckSdboot and transitions to Repair & Sync on error.
        h.get_by_role_and_label(Role::Button, "Check ESP & Signatures")
            .click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::CheckSdboot);

        sd_cust.borrow_mut().check_state =
            SdbootCheckUiState::Error("Missing pool blob".to_owned());
        h.run();
        assert!(
            h.query_by_role_and_label(Role::Button, "Check failed")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Repair & Sync")
                .is_some()
        );

        // Floating Apply bar is visible while dirty and emits ApplySdbootConfig.
        h.get_by_role_and_label(Role::Button, "Apply").click();
        h.run();
        assert!(matches!(
            &*last_action.borrow(),
            BootloaderViewAction::ApplySdbootConfig { config }
                if config.entry_order.first().map(String::as_str) == Some("7.3.7-2-cachyos-bore")
        ));
    }

    #[test]
    fn refind_wizard_eac_bridge_customizer_check_and_floating_apply_work_end_to_end() {
        let mut model = healthy_mode1_model();
        model.limine_deployed = false;
        model.limine_enabled = false;
        model.refind_deployed = false;
        model.refind_active = false;
        model.eac = Some(EacBootloaderStatus {
            verdict: eac::EacVerdict::Ready,
            eac_kernel_installed: Some("7.3.7-2-cachyos-eac".to_owned()),
            cert_enrolled_uefi_db: true,
            tpm2_present: true,
            iommu_enforcing: true,
            secure_boot_enabled: true,
            recovery_key_risk: false,
            eac_boot_entry_staged: true,
            findings: Vec::new(),
        });

        let i18n = I18n::new("en");
        let cmdline = std::rc::Rc::new(std::cell::RefCell::new(
            GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
        ));
        let limine_wizard = std::rc::Rc::new(std::cell::RefCell::new(LimineWizardState::default()));
        let limine_cust = std::rc::Rc::new(std::cell::RefCell::new(
            LimineCustomizerState::from_config(model.limine_zone1.clone()),
        ));
        let sd_wizard = std::rc::Rc::new(std::cell::RefCell::new(SdbootWizardState::default()));
        let sd_cust = std::rc::Rc::new(std::cell::RefCell::new(
            SdbootCustomizerState::from_config(model.sdboot_config.clone()),
        ));
        let rf_wizard = std::rc::Rc::new(std::cell::RefCell::new(RefindWizardState {
            step: RefindWizardStep::PreCheck,
            refind_pkg_present: true,
            btrfs_driver_src_present: true,
            sbctl_bin_present: true,
            setup_mode_active: Some(true),
        }));
        let mut init_rf_cust = RefindCustomizerState::from_config(model.refind_config.clone());
        init_rf_cust.reconcile_entry_order(&model.refind_installed_kernels);
        let rf_cust = std::rc::Rc::new(std::cell::RefCell::new(init_rf_cust));
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(BootloaderViewAction::None));

        let cmdline_cb = std::rc::Rc::clone(&cmdline);
        let limine_wizard_cb = std::rc::Rc::clone(&limine_wizard);
        let limine_cust_cb = std::rc::Rc::clone(&limine_cust);
        let sd_wizard_cb = std::rc::Rc::clone(&sd_wizard);
        let sd_cust_cb = std::rc::Rc::clone(&sd_cust);
        let rf_wizard_cb = std::rc::Rc::clone(&rf_wizard);
        let rf_cust_cb = std::rc::Rc::clone(&rf_cust);
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let i18n_cb = i18n.clone();

        let mut h = Harness::builder()
            .with_size([960.0, 2600.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view_all_tabs(
                    ui,
                    &model,
                    &mut cmdline_cb.borrow_mut(),
                    &mut limine_wizard_cb.borrow_mut(),
                    &mut limine_cust_cb.borrow_mut(),
                    &mut sd_wizard_cb.borrow_mut(),
                    &mut sd_cust_cb.borrow_mut(),
                    &mut rf_wizard_cb.borrow_mut(),
                    &mut rf_cust_cb.borrow_mut(),
                    &i18n_cb,
                );
                if act != BootloaderViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h.run();

        // Switch to rEFInd tab and verify isolation + clean initial state.
        h.get_by_role_and_label(Role::Button, "rEFInd").click();
        h.run();
        assert_all_controls_named(&h);
        assert!(h.query_by_label("GRUB boot options").is_none());
        assert!(h.query_by_label("Limine boot menu customizer").is_none());
        assert!(h.query_by_label("systemd-boot menu customizer").is_none());
        assert!(h.query_by_role_and_label(Role::Button, "Apply").is_none());

        // EAC Linux v2 BootNext Bridge button emits EacBootNextReboot.
        h.get_by_role_and_label(Role::Button, "Reboot into EAC mode (BootNext)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::EacBootNextReboot
        );

        // 4-step Guided Setup Wizard: Step 1 -> Step 2 -> Step 3 -> Step 4.
        h.get_by_role_and_label(Role::Button, "Continue to plan")
            .click();
        h.run();
        assert_eq!(rf_wizard.borrow().step, RefindWizardStep::Plan);

        h.get_by_role_and_label(Role::Button, "Continue to test boot")
            .click();
        h.run();
        assert_eq!(rf_wizard.borrow().step, RefindWizardStep::TestOnce);
        h.get_by_role_and_label(Role::Button, "Deploy & test rEFInd once (BootNext)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::DeployRefindTestOnce
        );

        h.get_by_role_and_label(Role::Button, "Next: Confirm default")
            .click();
        h.run();
        assert_eq!(rf_wizard.borrow().step, RefindWizardStep::ConfirmDefault);
        h.get_by_role_and_label(Role::Button, "Make rEFInd default (keep GRUB #2)")
            .click();
        h.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::DeployRefindPermanent
        );

        // Zone 2 reorder: move cachyos-bore up.
        h.get_by_role_and_label(Role::Button, "Move rEFInd 7.3.7-2-cachyos-bore up")
            .click();
        h.run();
        assert_eq!(
            rf_cust.borrow().config.entry_order[0],
            "7.3.7-2-cachyos-bore"
        );

        // Check rEFInd & Signatures emits CheckRefind and shows Repair & Sync on error.
        h.get_by_role_and_label(Role::Button, "Check rEFInd & Signatures")
            .click();
        h.run();
        assert_eq!(*last_action.borrow(), BootloaderViewAction::CheckRefind);

        rf_cust.borrow_mut().check_state =
            RefindCheckUiState::Error("Missing btrfs_x64.efi".to_owned());
        h.run();
        assert!(
            h.query_by_role_and_label(Role::Button, "Check failed")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Repair & Sync")
                .is_some()
        );

        // Floating Apply emits ApplyRefindConfig with updated entry_order.
        h.get_by_role_and_label(Role::Button, "Apply").click();
        h.run();
        assert!(matches!(
            &*last_action.borrow(),
            BootloaderViewAction::ApplyRefindConfig { config }
                if config.entry_order.first().map(String::as_str) == Some("7.3.7-2-cachyos-bore")
        ));

        // Floating Discard restores clean state and hides Apply bar.
        h.get_by_role_and_label(Role::Button, "Discard").click();
        h.run();
        assert!(!rf_cust.borrow().is_dirty());
        assert!(h.query_by_role_and_label(Role::Button, "Apply").is_none());
    }

    #[test]
    fn eac_buttons_stay_locked_until_installed_and_staged_and_badge_shows_ready_on_grub() {
        // 1. Not installed at all: Sync GRUB EAC menu & Remove EAC mode hidden;
        //    Copy Steam launch option & Reboot into EAC disabled.
        let mut not_installed = healthy_mode1_model();
        not_installed.limine_deployed = false;
        not_installed.limine_enabled = false;
        not_installed.eac = Some(EacBootloaderStatus {
            verdict: eac::EacVerdict::NeedsSetup,
            eac_kernel_installed: None,
            cert_enrolled_uefi_db: true,
            tpm2_present: true,
            iommu_enforcing: true,
            secure_boot_enabled: true,
            recovery_key_risk: false,
            eac_boot_entry_staged: false,
            findings: vec!["EAC kernel not installed".to_owned()],
        });
        let mut h_none = Harness::builder()
            .with_size([960.0, 1400.0])
            .build_ui(move |ui| {
                let _ = show_bootloader_view(ui, &not_installed);
            });
        h_none.run();
        assert_all_controls_named(&h_none);
        assert!(
            h_none
                .query_by_role_and_label(Role::Button, "Sync GRUB EAC menu")
                .is_none()
        );
        assert!(
            h_none
                .query_by_role_and_label(Role::Button, "Remove EAC mode")
                .is_none()
        );
        assert!(
            h_none
                .query_by_role_and_label(Role::Button, "Copy Steam launch option")
                .expect("copy steam button")
                .accesskit_node()
                .is_disabled()
        );
        assert!(
            h_none
                .query_by_role_and_label(Role::Button, "Reboot into EAC mode (once)")
                .expect("reboot eac button")
                .accesskit_node()
                .is_disabled()
        );
        assert!(
            h_none
                .query_by_role_and_label(Role::Label, "Needs setup")
                .is_some()
        );

        // 2. Partial state (kernel installed, ESP entry NOT staged): still locked!
        let mut partial = healthy_mode1_model();
        partial.limine_deployed = false;
        partial.limine_enabled = false;
        partial.eac = Some(EacBootloaderStatus {
            verdict: eac::EacVerdict::NeedsSetup,
            eac_kernel_installed: Some("6.19.2-cachyos-eac".to_owned()),
            cert_enrolled_uefi_db: true,
            tpm2_present: true,
            iommu_enforcing: true,
            secure_boot_enabled: true,
            recovery_key_risk: false,
            eac_boot_entry_staged: false,
            findings: Vec::new(),
        });
        let mut h_partial = Harness::builder()
            .with_size([960.0, 1400.0])
            .build_ui(move |ui| {
                let _ = show_bootloader_view(ui, &partial);
            });
        h_partial.run();
        assert!(
            h_partial
                .query_by_role_and_label(Role::Button, "Sync GRUB EAC menu")
                .is_none()
        );
        assert!(
            h_partial
                .query_by_role_and_label(Role::Button, "Copy Steam launch option")
                .expect("copy steam button")
                .accesskit_node()
                .is_disabled()
        );

        // 3. Installed & staged on GRUB (even when plan_eac_setup verdict is NeedsSetup
        //    due to ExperimentalGrub / daily kernel booted): badge must say "Ready" and
        //    Sync GRUB EAC menu + Copy Steam + Reboot + Remove must all be unlocked.
        let mut staged = healthy_mode1_model();
        staged.limine_deployed = false;
        staged.limine_enabled = false;
        staged.eac = Some(EacBootloaderStatus {
            verdict: eac::EacVerdict::NeedsSetup,
            eac_kernel_installed: Some("6.19.2-cachyos-eac".to_owned()),
            cert_enrolled_uefi_db: true,
            tpm2_present: true,
            iommu_enforcing: true,
            secure_boot_enabled: true,
            recovery_key_risk: false,
            eac_boot_entry_staged: true,
            findings: vec!["GRUB EAC support is experimental.".to_owned()],
        });
        let last_action = std::rc::Rc::new(std::cell::RefCell::new(BootloaderViewAction::None));
        let last_action_cb = std::rc::Rc::clone(&last_action);
        let staged_for_ready = staged.clone();
        let mut h_ready = Harness::builder()
            .with_size([960.0, 1400.0])
            .build_ui(move |ui| {
                let act = show_bootloader_view(ui, &staged_for_ready);
                if act != BootloaderViewAction::None {
                    *last_action_cb.borrow_mut() = act;
                }
            });
        h_ready.run();
        assert_all_controls_named(&h_ready);
        assert!(
            h_ready
                .query_by_role_and_label(Role::Label, "Ready")
                .is_some()
        );
        assert!(
            h_ready
                .query_by_role_and_label(Role::Label, "Needs setup")
                .is_none()
        );
        assert!(
            !h_ready
                .query_by_role_and_label(Role::Button, "Copy Steam launch option")
                .expect("copy steam button")
                .accesskit_node()
                .is_disabled()
        );
        assert!(
            !h_ready
                .query_by_role_and_label(Role::Button, "Reboot into EAC mode (once)")
                .expect("reboot eac button")
                .accesskit_node()
                .is_disabled()
        );
        assert!(
            h_ready
                .query_by_role_and_label(Role::Button, "Remove EAC mode")
                .is_some()
        );
        h_ready
            .get_by_role_and_label(Role::Button, "Sync GRUB EAC menu")
            .click();
        h_ready.run();
        assert_eq!(
            *last_action.borrow(),
            BootloaderViewAction::SyncGrubEacBootnext
        );

        // 4. While booted into a CachyOS EAC kernel, Remove EAC mode must be disabled.
        let mut h_running_eac = Harness::builder()
            .with_size([960.0, 600.0])
            .build_ui(move |ui| {
                let t = theme::tokens_of(ui);
                let _ = show_eac_card(ui, &staged, false, None, false, true, &t);
            });
        h_running_eac.run();
        assert_all_controls_named(&h_running_eac);
        let remove_eac_btn = h_running_eac
            .query_by_role_and_label(Role::Button, "Remove EAC mode")
            .expect("Remove EAC mode button");
        assert!(
            remove_eac_btn.accesskit_node().is_disabled(),
            "Remove EAC mode must be disabled while currently booted into an EAC kernel"
        );
    }

    #[test]
    fn refind_eac_bridge_disables_controls_when_eac_not_installed() {
        let mut model = healthy_mode1_model();
        model.limine_deployed = false;
        model.limine_enabled = false;
        model.refind_active = true;
        model.eac = Some(EacBootloaderStatus {
            verdict: eac::EacVerdict::NeedsSetup,
            eac_kernel_installed: None,
            cert_enrolled_uefi_db: false,
            tpm2_present: true,
            iommu_enforcing: true,
            secure_boot_enabled: true,
            recovery_key_risk: false,
            eac_boot_entry_staged: false,
            findings: Vec::new(),
        });
        let mut h = Harness::builder()
            .with_size([960.0, 2200.0])
            .build_ui(move |ui| {
                let _ = show_bootloader_view(ui, &model);
            });
        h.run();
        assert_all_controls_named(&h);
        assert!(
            h.query_by_role_and_label(Role::Button, "Reboot into EAC mode (BootNext)")
                .expect("refind bootnext button")
                .accesskit_node()
                .is_disabled()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Copy Steam launch option")
                .expect("refind copy steam button")
                .accesskit_node()
                .is_disabled()
        );
    }

    #[test]
    fn limine_customizer_rejects_invalid_cmdline_and_excludes_eac_kernels() {
        let model = healthy_mode1_model();
        let mut cust = LimineCustomizerState::from_config(model.limine_zone1.clone());
        cust.reconcile_entry_order(&[
            "6.19.2-cachyos-eac".to_owned(),
            "7.3.7+deb14-amd64".to_owned(),
        ]);
        assert!(
            cust.config
                .entry_order
                .iter()
                .all(|k| !eac::is_eac_kernel_release(k)),
            "Limine Zone 2 must never include EAC kernels"
        );

        cust.active_tab = LimineCustomizerTab::KernelParams;
        cust.config.cmdline_extra = "quiet root=/dev/sda1".to_owned();
        let cust_rc = std::rc::Rc::new(std::cell::RefCell::new(cust));
        let cust_cb = std::rc::Rc::clone(&cust_rc);
        let cmdline_rc = std::rc::Rc::new(std::cell::RefCell::new(
            GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
        ));
        let cmdline_cb = std::rc::Rc::clone(&cmdline_rc);
        let wizard_rc = std::rc::Rc::new(std::cell::RefCell::new(LimineWizardState::default()));
        let wizard_cb = std::rc::Rc::clone(&wizard_rc);
        let i18n = I18n::new("en");

        let mut h = Harness::builder()
            .with_size([960.0, 1800.0])
            .build_ui(move |ui| {
                let _ = show_bootloader_view_full(
                    ui,
                    &model,
                    &mut cmdline_cb.borrow_mut(),
                    &mut wizard_cb.borrow_mut(),
                    &mut cust_cb.borrow_mut(),
                    &i18n,
                );
            });
        h.run();
        assert_all_controls_named(&h);
        let apply_btn = h
            .query_by_role_and_label(Role::Button, "Apply")
            .expect("Limine floating Apply button");
        assert!(
            apply_btn.accesskit_node().is_disabled(),
            "Limine Apply must stay disabled when cmdline_extra contains boot-critical root="
        );
    }

    #[test]
    fn bootloader_tabs_show_expected_maturity_badges_and_keep_grub_quiet() {
        let mut model = healthy_mode1_model();
        model.limine_deployed = false;
        model.limine_enabled = false;
        model.sdboot_active = false;
        model.refind_active = false;

        let cmdline = std::rc::Rc::new(std::cell::RefCell::new(
            GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
        ));
        let limine_wiz = std::rc::Rc::new(std::cell::RefCell::new(LimineWizardState::default()));
        let limine_cust = std::rc::Rc::new(std::cell::RefCell::new(
            LimineCustomizerState::from_config(model.limine_zone1.clone()),
        ));
        let sd_wiz = std::rc::Rc::new(std::cell::RefCell::new(SdbootWizardState::default()));
        let sd_cust = std::rc::Rc::new(std::cell::RefCell::new(
            SdbootCustomizerState::from_config(model.sdboot_config.clone()),
        ));
        let rf_wiz = std::rc::Rc::new(std::cell::RefCell::new(RefindWizardState::default()));
        let rf_cust = std::rc::Rc::new(std::cell::RefCell::new(
            RefindCustomizerState::from_config(model.refind_config.clone()),
        ));
        let i18n = I18n::new("en");

        let mut h = Harness::builder()
            .with_size([960.0, 1400.0])
            .build_ui(move |ui| {
                let _ = show_bootloader_view_all_tabs(
                    ui,
                    &model,
                    &mut cmdline.borrow_mut(),
                    &mut limine_wiz.borrow_mut(),
                    &mut limine_cust.borrow_mut(),
                    &mut sd_wiz.borrow_mut(),
                    &mut sd_cust.borrow_mut(),
                    &mut rf_wiz.borrow_mut(),
                    &mut rf_cust.borrow_mut(),
                    &i18n,
                );
            });
        h.run();

        // Default tab is GRUB: clean and quiet, no experimental badge.
        assert!(
            h.query_by_role_and_label(Role::Label, "Experimental (code reviewed)")
                .is_none(),
            "GRUB tab must stay clean without experimental badge"
        );
        assert!(
            h.query_by_role_and_label(Role::Label, "Experimental (untested)")
                .is_none(),
            "GRUB tab must stay clean without experimental badge"
        );

        // Switch to Limine tab.
        h.get_by_role_and_label(Role::Button, "Limine").click();
        h.run();
        assert!(
            h.query_by_role_and_label(Role::Label, "Experimental (code reviewed)")
                .is_some(),
            "Limine tab must show Experimental (code reviewed) badge"
        );
        assert!(
            h.query_by_label("Code reviewed - not yet verified on bare-metal hardware.")
                .is_some(),
            "Limine tab must show bare-metal verification note"
        );

        // Switch to systemd-boot tab.
        h.get_by_role_and_label(Role::Button, "systemd-boot").click();
        h.run();
        assert!(
            h.query_by_role_and_label(Role::Label, "Experimental (code reviewed)")
                .is_some(),
            "systemd-boot tab must show Experimental (code reviewed) badge"
        );
        assert!(
            h.query_by_label("Code reviewed - not yet verified on bare-metal hardware.")
                .is_some(),
            "systemd-boot tab must show bare-metal verification note"
        );

        // Switch to rEFInd tab.
        h.get_by_role_and_label(Role::Button, "rEFInd").click();
        h.run();
        assert!(
            h.query_by_role_and_label(Role::Label, "Experimental (untested)")
                .is_some(),
            "rEFInd tab must show Experimental (untested) badge"
        );
        assert!(
            h.query_by_label("Experimental - untested on hardware; theoretically supported.")
                .is_some(),
            "rEFInd tab must show untested note"
        );
    }

    #[test]
    fn bootloader_locks_alt_loaders_on_ubuntu_while_keeping_eac_bootnext_unlocked() {
        use debian_update_core::sysroot::SysRoot;
        use debian_update_core::testkit::TempDir;

        let tmp = TempDir::new("boot-ubuntu").expect("tmp");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/etc")).expect("mkdir");
        std::fs::create_dir_all(root.path("/run/systemd/system")).expect("mkdir systemd");
        std::fs::write(
            root.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        )
        .expect("os-release");
        let profile = DistroProfile::detect(&root);
        assert!(profile.init.is_systemd());

        let mut model = healthy_mode1_model();
        model.limine_deployed = false;
        model.limine_enabled = false;
        model.sdboot_active = false;
        model.refind_active = false;
        model.eac = Some(EacBootloaderStatus {
            verdict: eac::EacVerdict::Ready,
            eac_kernel_installed: Some("7.3.7-3-cachyos-eac".to_owned()),
            cert_enrolled_uefi_db: true,
            tpm2_present: true,
            iommu_enforcing: true,
            secure_boot_enabled: true,
            recovery_key_risk: false,
            eac_boot_entry_staged: true,
            findings: Vec::new(),
        });

        let cmdline = std::rc::Rc::new(std::cell::RefCell::new(
            GrubCmdlineEditorState::from_cmdline(&model.grub_cmdline_default),
        ));
        let limine_wiz = std::rc::Rc::new(std::cell::RefCell::new(LimineWizardState::default()));
        let limine_cust = std::rc::Rc::new(std::cell::RefCell::new(
            LimineCustomizerState::from_config(model.limine_zone1.clone()),
        ));
        let sd_wiz = std::rc::Rc::new(std::cell::RefCell::new(SdbootWizardState::default()));
        let sd_cust = std::rc::Rc::new(std::cell::RefCell::new(
            SdbootCustomizerState::from_config(model.sdboot_config.clone()),
        ));
        let rf_wiz = std::rc::Rc::new(std::cell::RefCell::new(RefindWizardState::default()));
        let rf_cust = std::rc::Rc::new(std::cell::RefCell::new(
            RefindCustomizerState::from_config(model.refind_config.clone()),
        ));
        let i18n = I18n::new("en");

        let mut h = Harness::builder()
            .with_size([960.0, 1400.0])
            .build_ui(move |ui| {
                let _ = show_bootloader_view_all_tabs_with_profile(
                    ui,
                    &model,
                    &mut cmdline.borrow_mut(),
                    &mut limine_wiz.borrow_mut(),
                    &mut limine_cust.borrow_mut(),
                    &mut sd_wiz.borrow_mut(),
                    &mut sd_cust.borrow_mut(),
                    &mut rf_wiz.borrow_mut(),
                    &mut rf_cust.borrow_mut(),
                    &i18n,
                    Some(&profile),
                );
            });
        h.run();

        let eac_btn = h
            .query_by_role_and_label(Role::Button, "Reboot into EAC mode (once)")
            .expect("EAC BootNext button");
        assert!(
            !eac_btn.accesskit_node().is_disabled(),
            "EAC GRUB one-shot BootNext must remain unlocked on Ubuntu"
        );

        h.get_by_role_and_label(Role::Button, "Limine").click();
        h.run();
        assert!(
            h.query_by_label("Limine deployment locked by RustGuard")
                .is_some()
        );
        assert!(
            h.get_by_role_and_label(Role::Button, "Test Limine once (BootNext)")
                .accesskit_node()
                .is_disabled()
        );
    }
}
