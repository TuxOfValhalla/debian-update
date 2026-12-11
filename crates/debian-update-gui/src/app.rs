//! The window: the sidebar (app icon, wordmark, menu, RustGuard line) and the page in front.
//!
//! Nothing runs in the background and nothing asks for a frame by itself: egui paints when there
//! is input, and the window asks for one only when its own state changed (a click). The theme is
//! installed only when the pack, mode, density or motion change.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::Duration;

use debian_update_core::amd::{AmdComputeRecommendation, AmdHardwareReport, AmdPciGpu};
use debian_update_core::appimage::{
    DiscoveredAppImage, ElfAppImageMeta, ExternalManager, FuseStatus, UpdateSource,
};
use debian_update_core::cachyos::{self, CpuLevel};
use debian_update_core::conffiles::{
    ArtifactKind, Choice as ConffileChoice, ConffileEntry, ConffileGroup, ConffileScan,
    DiffPreview, Recommendation,
};
use debian_update_core::curated::{self as core_curated, GpuProfile};
use debian_update_core::curated_apps::{self, CuratedAppView, DesktopKind, DmemCgroupProbe};
use debian_update_core::distro::{DistroKind, DistroProfile};
use debian_update_core::doctor::{CheckStatus, DoctorCategory, DoctorFinding, DoctorReport};
use debian_update_core::dpkg::Package as DpkgPackage;
use debian_update_core::extrepo::{DebGetOrigin, DebGetPackage, ExtrepoEntry};
use debian_update_core::held::{self, Judgement, Verdict};
use debian_update_core::helper::{self as core_helper, HelperRequest, HelperVerb};
use debian_update_core::kernel::{self, KernelRelease};
use debian_update_core::limine::{EspCapacityTier, EspInfo, EspProbe, OverlayBootLock, SignerMode};
use debian_update_core::multilib::{self, GpuMultilibKind, MultilibReport, MultilibState};
use debian_update_core::needrestart;
use debian_update_core::noctalia_sync;
use debian_update_core::nvidia::{
    self, KernelDkmsObservation, KernelModulePlan, ModuleSource, MultiarchStatus, NvidiaHardware,
    NvidiaOneClickInput, PciNvidiaGpu, TrinityReport, TrinityVerdict,
};
use debian_update_core::plan::PlanFingerprint;
use debian_update_core::preflight;
use debian_update_core::printers::{
    ConfiguredPrinter, CupsStackStatus, DiscoveredPrinter, DiscoveryTransport, PrinterState,
    PrintersReport, ServiceState,
};
use debian_update_core::reboot;
use debian_update_core::runner::{Cmd, CommandRunner, Output, SystemRunner};
use debian_update_core::secureboot::{KeyPair, MokState, SecureBoot};
use debian_update_core::sources::{
    self, FindingSeverity, RepoType, SourceEntry, SourceFormat, SourcesReport,
};
use debian_update_core::sysadmin::{
    FailedService, FirewallBackend, FirewallProfile, FirewallStatus, GroupMembership, HardwareGroup,
};
use debian_update_core::sysroot::SysRoot;
use debian_update_core::tweaks::{
    TweakId, TweakScope, TweakState, TweakStatus, spec as tweak_spec,
};
use debian_update_core::txlog::{DeltaKind, PackageDelta, TransactionRecord, TxStatus};
use debian_update_i18n::{I18n, Key};
use eframe::egui::{
    self, CentralPanel, Frame, Id, Margin, Panel, Rect, Sense, Stroke, Ui, pos2, vec2,
};

use crate::actions::{
    self, ActionEvent, ActionRequest, ActionRunner, HelperExitKind, HelperRunOutcome,
};
use crate::config::{self, GuiConfig};
use crate::crisp::{self, CrispImage, ThemedImage};
use crate::help_card::{self, HelpCardConfig, HelpCardSpec};
use crate::icons::Icon;
use crate::live;
use crate::model::{Facts, Model, debian_brand_release, free_on_root, pretty_name};
use crate::overlays;
use crate::pages;
use crate::pages::disks::{DiskIdentifyAs, DiskPartitionView, DisksPageAction, DisksPageModel};
use crate::pages::doctor_hub::{SystemHubCard, SystemHubTarget};
use crate::pages::firmware::{FirmwareLogAccess, FirmwarePageAction, FirmwarePageModel};
use crate::pages::printers::{PrintersPageAction, PrintersPageState};
use crate::pages::snapshots::{SnapshotRow, SnapshotsPageAction, SnapshotsPageModel};
use crate::theme::{self, Density, Look, Mode, Tokens, fonts, size, space};
use crate::widgets::{self, Kind, Size, Tone, Txt};

/// Compact state for the Overview + Sidebar EAC quick-action controls.
/// Only present when Easy Anti-Cheat Linux v2 is actually installed and staged on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EacQuickActionState {
    /// Installed CachyOS EAC kernel release string (e.g. `7.3.7-3-cachyos-eac`).
    pub kernel: String,
    /// True when the currently booted kernel is already an EAC kernel.
    pub running_eac: bool,
}

/// The pages of the menu (`docs/research/gui/README.md` §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    Overview,
    Updates,
    Software,
    Kernels,
    Nvidia,
    Curated,
    AppImages,
    Tweaks,
    Tools,
    Doctor,
    Settings,
}

impl Page {
    /// The menu text.
    pub fn key(self) -> Key {
        match self {
            Page::Overview => Key::GUI_NAV_OVERVIEW,
            Page::Updates => Key::GUI_NAV_UPDATES,
            Page::Software => Key::GUI_NAV_SOFTWARE,
            Page::Kernels => Key::GUI_NAV_KERNELS,
            Page::Nvidia => Key::GUI_NAV_NVIDIA,
            Page::Curated => Key::GUI_NAV_CURATED,
            Page::AppImages => Key::GUI_NAV_APPIMAGES,
            Page::Tweaks => Key::GUI_NAV_TWEAKS,
            Page::Tools => Key::GUI_NAV_TOOLS,
            Page::Doctor => Key::GUI_NAV_DOCTOR,
            Page::Settings => Key::GUI_NAV_SETTINGS,
        }
    }

    pub fn icon(self) -> Icon {
        match self {
            Page::Overview => Icon::Home,
            Page::Updates => Icon::Update,
            Page::Software => Icon::Search,
            Page::Kernels => Icon::Kernel,
            Page::Nvidia => Icon::Gpu,
            Page::Curated => Icon::Grid,
            Page::AppImages => Icon::AppImage,
            Page::Tweaks => Icon::Tweaks,
            Page::Tools => Icon::Tools,
            Page::Doctor => Icon::Doctor,
            Page::Settings => Icon::Settings,
        }
    }

    /// A power tool (hidden with "Show power tools" off).
    pub fn power_tool(self) -> bool {
        matches!(
            self,
            Page::Kernels
                | Page::Nvidia
                | Page::Curated
                | Page::AppImages
                | Page::Tweaks
                | Page::Tools
        )
    }

    pub const MAIN: [Page; 3] = [Page::Overview, Page::Updates, Page::Software];
    pub const POWER: [Page; 6] = [
        Page::Kernels,
        Page::Nvidia,
        Page::Curated,
        Page::AppImages,
        Page::Tweaks,
        Page::Tools,
    ];
    pub const BOTTOM: [Page; 2] = [Page::Doctor, Page::Settings];
}

/// The tabs of the Updates page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdatesTab {
    #[default]
    Ready,
    Held,
    History,
}

/// The views of the System & Doctor page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DoctorTab {
    #[default]
    Overview,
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

/// State for the visible 2.5 s RustGuard verification/cancel countdown when safe held-back
/// packages are included in a standard `Update now` order.
#[derive(Debug, Clone)]
pub struct PendingOrderCountdown {
    pub order: debian_update_core::update_order::UpdateOrder,
    pub started_at: std::time::Instant,
    pub duration_ms: u64,
}

/// The active lifecycle view of the Updates page.
#[derive(Debug, Clone, Default)]
#[allow(clippy::large_enum_variant)]
pub enum UpdatesView {
    #[default]
    Plan,
    /// Visible 2.5 s RustGuard verification/cancel window before executing an order that includes
    /// safe `CanInstallNow` held-back packages (`0` removals).
    VerifyingOrder(PendingOrderCountdown),
    Progress(pages::updates_states::RunProgressModel),
    /// Calm post-update transition while refreshing APT/Flatpak/system state so stale counts never flash.
    Finalizing,
    Done {
        advice: reboot::Assessment,
        needrestart: Option<needrestart::Report>,
        open_apps: Vec<String>,
    },
    Failed {
        cause: String,
        safe_summary: String,
        repair_steps: Vec<String>,
        details: String,
    },
}

/// Dark, light or the desktop's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeChoice {
    #[default]
    System,
    Dark,
    Light,
}

/// How often the check looks for updates (shown only; the check service is D13's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Every {
    #[default]
    Hour,
    Day,
    Week,
}

/// What happens when Debian has a new version of a settings file the user changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Conffiles {
    #[default]
    Ask,
    KeepMine,
}

/// What a left-click on the tray icon opens. Right-click always shows both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrayLeftClick {
    #[default]
    Cli,
    Gui,
}

/// The Settings page's values. Persisted to `config.json` via D103.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub theme: ThemeChoice,
    pub look: Look,
    pub density: Density,
    pub reduce_motion: bool,
    pub show_power_tools: bool,
    pub every: Every,
    pub flatpak: bool,
    pub snap: bool,
    pub flatpak_everyone: bool,
    pub battery: u8,
    pub conffiles: Conffiles,
    pub technical: bool,
    pub terminal: bool,
    pub tray_left_click: TrayLeftClick,
    pub middle_click_help: bool,
    pub readonly_probes_prompt_dismissed: bool,
    pub auto_include_safe_held: bool,
    pub allow_mixed_archives: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            theme: ThemeChoice::System,
            look: Look::Frost,
            density: Density::Comfortable,
            reduce_motion: false,
            show_power_tools: true,
            every: Every::Hour,
            flatpak: true,
            snap: false,
            flatpak_everyone: true,
            battery: 40,
            conffiles: Conffiles::Ask,
            technical: false,
            terminal: false,
            tray_left_click: TrayLeftClick::default(),
            middle_click_help: true,
            readonly_probes_prompt_dismissed: false,
            auto_include_safe_held: true,
            allow_mixed_archives: false,
        }
    }
}

/// Action deferred while the user responds to the Mixed Release Archives `WarnGate` dialog.
#[derive(Debug, Clone)]
pub enum PendingMixedArchiveAction {
    TriggerApplyPlan,
    ExecuteUnifiedUpdate {
        safe_held_order: Option<(String, Vec<String>)>,
    },
    InstallHeldSafe {
        package: String,
    },
    Helper(HelperRequest),
    InstallQueue(Vec<(String, ActionRequest)>),
    /// No automatic follow-up action; used when opened from a failed helper response.
    None,
}

/// Active Mixed Release Archives `WarnGate` confirmation modal state.
#[derive(Debug, Clone)]
pub struct PendingMixedArchiveGate {
    pub warn_code: &'static str,
    pub reason: String,
    pub action: PendingMixedArchiveAction,
}

/// The installed look, to install it again only when it changes.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Installed {
    tokens: Tokens,
    density: Density,
    reduce_motion: bool,
    weights: bool,
}

/// Read-only live data source parameters for [`App::new_live`] and [`App::refresh_live`].
#[derive(Clone)]
struct LiveSource {
    root: SysRoot,
    home: Option<PathBuf>,
    txlog_state_dir: Option<PathBuf>,
    username: String,
}

/// Progressive read-only background live-load updates sent to the UI thread.
enum LiveLoadUpdate {
    /// Fast read-only page models (Doctor, Kernels, NVIDIA, Tweaks, Bootloader, etc.).
    PageData(Box<live::LiveData>),
    /// Full APT upgrade simulation and Flatpak updates model.
    ModelReady(Box<Model>),
    /// One completed live RustGuard judgement streamed for a held-back package.
    HeldJudgement(held::Judgement),
    /// Signals that the background RustGuard held-package check pass has completed.
    HeldJudgementsFinished,
    /// Optional non-APT updates for installed CachyOS kernels, CachyOS NVIDIA Master, and Noctalia.
    UnifiedExtras(Box<actions::UnifiedUpdateExtras>),
    /// Signals that the background loader thread has completed all scheduled stages.
    Finished,
}

pub struct App {
    pub i18n: I18n,
    pub model: Model,
    pub page: Page,
    pub updates_tab: UpdatesTab,
    pub doctor_tab: DoctorTab,
    pub updates_view: UpdatesView,
    pub kernels_model: pages::kernels::KernelPageModel,
    pub kernels_cachyos_state: pages::kernels::KernelCachyOsState,
    pub nvidia_model: pages::nvidia::NvidiaPageModel,
    pub pci_nvidia_gpus: Vec<PciNvidiaGpu>,
    pub nvidia_full_model: pages::nvidia::NvidiaFullModel,
    pub nvidia_full_state: pages::nvidia::NvidiaFullState,
    pub curated_desktop: Option<pages::curated::HyprlandDesktopOverview>,
    pub curated_gaming_apps: Vec<CuratedAppView>,
    pub curated_dmem_probe: Option<DmemCgroupProbe>,
    pub curated_state: pages::curated::CuratedPageState,
    pub installed_apt_versions: BTreeMap<String, String>,
    pub installed_flatpaks: BTreeSet<String>,
    pub installed_opt_bundles: BTreeSet<String>,
    pub extrepos: Vec<ExtrepoEntry>,
    pub debget_pkgs: Vec<DebGetPackage>,
    pub tx_history: Vec<TransactionRecord>,
    pub doctor_report: DoctorReport,
    pub sources_report: SourcesReport,
    pub conffiles_scan: ConffileScan,
    pub conffiles_previews: BTreeMap<PathBuf, DiffPreview>,
    pub conffiles_state: pages::conffiles::ConffilesPageState,
    pub held_judgements: Vec<held::Judgement>,
    /// True while background RustGuard checks on held-back packages are still running.
    pub held_judging: bool,
    pub tweak_statuses: Vec<TweakStatus>,
    pub tweaks_state: pages::tweaks::TweaksPageState,
    pub software_model: pages::software::SoftwarePageModel,
    pub software_state: pages::software::SoftwarePageState,
    pub firewall_status: FirewallStatus,
    pub firewall_profile: FirewallProfile,
    pub failed_services: Vec<FailedService>,
    pub hardware_groups: Vec<GroupMembership>,
    pub multilib_report: MultilibReport,
    pub multilib_include_gaming_extras: bool,
    pub amd_graphics: pages::amd::AmdGraphicsViewModel,
    pub bootloader: pages::bootloader::BootloaderOverviewModel,
    pub grub_cmdline_editor: pages::bootloader::GrubCmdlineEditorState,
    pub limine_wizard: pages::bootloader::LimineWizardState,
    pub limine_customizer: pages::bootloader::LimineCustomizerState,
    pub sdboot_wizard: pages::bootloader::SdbootWizardState,
    pub sdboot_customizer: pages::bootloader::SdbootCustomizerState,
    pub refind_wizard: pages::bootloader::RefindWizardState,
    pub refind_customizer: pages::bootloader::RefindCustomizerState,
    pub readonly_probes_policy: debian_update_core::readonly_probes::ProbePolicyConfig,
    pub readonly_probes_dialog:
        Option<std::collections::BTreeSet<debian_update_core::readonly_probes::ProbeCategory>>,
    pub disks_model: pages::disks::DisksPageModel,
    pub disks_state: pages::disks::DisksPageState,
    pub printers_report: PrintersReport,
    pub printers_state: PrintersPageState,
    pub snapshots_model: pages::snapshots::SnapshotsPageModel,
    pub firmware_model: pages::firmware::FirmwarePageModel,
    pub appimages: Vec<DiscoveredAppImage>,
    pub appimage_fuse: FuseStatus,
    pub toasts: overlays::ToastQueue,
    pub active_dialog: Option<overlays::DialogKind>,
    /// Active Mixed Release Archives `WarnGate` 3-button confirmation dialog.
    pub pending_mixed_archive_gate: Option<PendingMixedArchiveGate>,
    /// One-shot consent granted via "Allow once" for the current update or safe-held run.
    pub allow_mixed_archives_once: bool,
    /// Detected host [`DistroProfile`] for RustGuard `WarnGate` evaluation.
    pub distro_profile: Option<DistroProfile>,
    /// Centered floating progress modal shown while staging and installing kernels, NVIDIA bundles,
    /// or single/batch Software and Curated apps.
    pub kernel_progress_modal: Option<overlays::KernelProgressModal>,
    /// Sequential queue of remaining app installs for Software / Curated multi-select batches.
    pending_install_queue: VecDeque<(String, ActionRequest)>,
    /// Total number of items in the active single/batch app install run (`0` when idle).
    batch_install_total: usize,
    /// Number of completed items in the active single/batch app install run.
    batch_install_done: usize,
    /// Percentage slice `(start, end)` mapped onto `HelperProgress` for the current modal step.
    modal_progress_range: (u8, u8),
    /// True while the active confirmation dialog is confirming a system reboot.
    pub pending_confirm_reboot: bool,
    /// True while the active confirmation dialog is confirming a one-time UEFI `BootNext` into EAC.
    pub pending_confirm_eac_boot: bool,
    /// Latest live reboot / session-restart assessment.
    pub reboot_assessment: reboot::Assessment,
    /// Package names scheduled in the most recent update run (merged into post-update reboot advice).
    last_run_upgraded_packages: Vec<String>,
    pub settings: Settings,
    /// The Updates page's expert list is open.
    pub expert_open: bool,
    /// Detected host distribution (defaults to `DistroKind::Debian` in deterministic tests).
    pub distro_kind: DistroKind,
    logo: CrispImage,
    logo_checking: CrispImage,
    wordmark: ThemedImage,
    window_title_distro: Option<DistroKind>,
    installed: Option<Installed>,
    fonts_given: bool,
    /// Optional `config.json` path for live settings persistence (`None` in deterministic tests).
    config_path: Option<PathBuf>,
    /// Explicit language override persisted to `config.json` (`None` follows desktop locale).
    language_override: Option<String>,
    /// Last observed `i18n.lang()` to detect interactive language changes in Settings.
    last_lang: &'static str,
    /// Snapshot of the last loaded/saved `GuiConfig` to write only on actual changes.
    last_saved_config: Option<GuiConfig>,
    /// Allowlist-filtered ranked CachyOS HTTPS mirrors persisted in `config.json`.
    pub cachyos_mirrors: Vec<String>,
    /// Allowlist-filtered ranked Arch `multilib` HTTPS mirrors persisted in `config.json`.
    pub arch_multilib_mirrors: Vec<String>,
    /// UNIX timestamp of the last successful mirror ranking run.
    pub mirrors_ranked_at: Option<u64>,
    /// Measured RTT (ms) of the top ranked CachyOS mirror.
    pub cachyos_mirror_rtt_ms: Option<u64>,
    /// True while parallel mirror ranking is running in the background.
    pub ranking_mirrors: bool,
    /// Optional read-only live system source (`None` in deterministic `App::new`).
    live_source: Option<LiveSource>,
    /// True while an asynchronous live update check (Stage 2/3) is running in the background.
    pub live_loading: bool,
    /// Receiver for progressive background live-load results (`None` at rest).
    live_load_rx: Option<Receiver<LiveLoadUpdate>>,
    /// True when the active background load includes APT/Flatpak/remote update checks.
    live_load_is_full_refresh: bool,
    /// Queues a forced full refresh if requested while a Stage-1-only startup load is still running.
    pending_force_refresh: bool,
    /// Passively discovered updates for installed CachyOS kernels, CachyOS NVIDIA, and Curated Noctalia.
    pub unified_extras: actions::UnifiedUpdateExtras,
    /// Newer DebianUpdate release available on GitHub, if discovered.
    pub self_update_available: Option<debian_update_core::self_update::SelfUpdateRelease>,
    /// True once at least one DebianUpdate self-update check has completed.
    pub self_update_checked: bool,
    /// True while a background DebianUpdate self-update check is in flight.
    pub self_update_checking: bool,
    /// True while a 1-click verified DebianUpdate self-upgrade is in flight.
    pub self_update_installing: bool,
    /// Last error from checking for DebianUpdate self-updates, if any.
    pub self_update_error: Option<String>,
    /// Non-blocking background action runner (spawns zero threads at rest).
    action_runner: ActionRunner,
    #[cfg(test)]
    pub capture_actions: bool,
    #[cfg(test)]
    pub captured_actions: Vec<ActionRequest>,
    /// Spike S1: the frames drawn, and the start of the process (`DEBIAN_UPDATE_GUI_MEASURE`).
    pub frames: u64,
    pub measure: Option<std::time::Instant>,
}

impl App {
    pub fn new(i18n: I18n, model: Model) -> App {
        let (conffiles_scan, conffiles_previews) = sample_conffiles();
        let last_lang = i18n.lang();
        let nvidia_model = sample_nvidia_model();
        let pci_nvidia_gpus = sample_pci_nvidia_gpus();
        let nvidia_full_model = sample_nvidia_full_model(nvidia_model.clone(), &pci_nvidia_gpus);
        let (curated_gaming_apps, curated_dmem_probe) = sample_curated_gaming_apps();
        let bootloader = sample_bootloader();
        let grub_cmdline_editor = pages::bootloader::GrubCmdlineEditorState::from_cmdline(
            &bootloader.grub_cmdline_default,
        );
        let limine_wizard = pages::bootloader::LimineWizardState::probe_readonly();
        let mut limine_customizer =
            pages::bootloader::LimineCustomizerState::from_config(bootloader.limine_zone1.clone());
        limine_customizer.reconcile_entry_order(&bootloader.installed_non_eac_kernels);
        let mut sdboot_wizard = pages::bootloader::SdbootWizardState::probe_readonly();
        sdboot_wizard.selected_profile = bootloader.sdboot_profile;
        let mut sdboot_customizer =
            pages::bootloader::SdbootCustomizerState::from_config(bootloader.sdboot_config.clone());
        sdboot_customizer.reconcile_entry_order(&bootloader.sdboot_installed_kernels);
        let refind_wizard = pages::bootloader::RefindWizardState::probe_readonly();
        let mut refind_customizer =
            pages::bootloader::RefindCustomizerState::from_config(bootloader.refind_config.clone());
        refind_customizer.reconcile_entry_order(&bootloader.refind_installed_kernels);
        let tx_history = sample_tx_history();
        let disks_model = sample_disks_model();
        let printers_report = sample_printers_report();
        let snapshots_model = sample_snapshots_model(&tx_history);
        let firmware_model = sample_firmware_model();
        App {
            i18n,
            model,
            page: Page::Overview,
            updates_tab: UpdatesTab::Ready,
            doctor_tab: DoctorTab::Overview,
            updates_view: UpdatesView::Plan,
            kernels_model: sample_kernels_model(),
            kernels_cachyos_state: pages::kernels::KernelCachyOsState::default(),
            nvidia_model,
            pci_nvidia_gpus,
            nvidia_full_model,
            nvidia_full_state: pages::nvidia::NvidiaFullState::default(),
            curated_desktop: Some(sample_hyprland_desktop()),
            curated_gaming_apps,
            curated_dmem_probe: Some(curated_dmem_probe),
            curated_state: pages::curated::CuratedPageState::default(),
            installed_apt_versions: BTreeMap::from([
                ("hyprland".to_owned(), "0.57.2+ds-1".to_owned()),
                ("noctalia".to_owned(), "5.6.0-1~norse1".to_owned()),
                ("mangohud".to_owned(), "0.8.4+dfsg-1+b2".to_owned()),
                ("gamemode".to_owned(), "1.8.2-1".to_owned()),
            ]),
            installed_flatpaks: BTreeSet::new(),
            installed_opt_bundles: BTreeSet::new(),
            extrepos: sample_extrepos(),
            debget_pkgs: sample_debget_pkgs(),
            tx_history,
            doctor_report: sample_doctor_report(),
            sources_report: sample_sources_report(),
            conffiles_scan,
            conffiles_previews,
            conffiles_state: pages::conffiles::ConffilesPageState::default(),
            held_judgements: sample_held_judgements(),
            held_judging: false,
            tweak_statuses: sample_tweak_statuses(),
            tweaks_state: pages::tweaks::TweaksPageState::default(),
            software_model: sample_software_model(),
            software_state: pages::software::SoftwarePageState::default(),
            firewall_status: sample_firewall_status(),
            firewall_profile: FirewallProfile::Home,
            failed_services: sample_failed_services(),
            hardware_groups: sample_hardware_groups(),
            multilib_report: sample_multilib_report(),
            multilib_include_gaming_extras: false,
            amd_graphics: sample_amd_graphics(),
            bootloader,
            grub_cmdline_editor,
            limine_wizard,
            limine_customizer,
            sdboot_wizard,
            sdboot_customizer,
            refind_wizard,
            refind_customizer,
            readonly_probes_policy: debian_update_core::readonly_probes::ProbePolicyConfig::default(
            ),
            readonly_probes_dialog: None,
            disks_model,
            disks_state: pages::disks::DisksPageState::default(),
            printers_report,
            printers_state: PrintersPageState::default(),
            snapshots_model,
            firmware_model,
            appimages: sample_appimages(),
            appimage_fuse: sample_appimage_fuse(),
            toasts: overlays::ToastQueue::new(),
            active_dialog: None,
            pending_mixed_archive_gate: None,
            allow_mixed_archives_once: false,
            distro_profile: None,
            kernel_progress_modal: None,
            pending_install_queue: VecDeque::new(),
            batch_install_total: 0,
            batch_install_done: 0,
            modal_progress_range: (84, 98),
            pending_confirm_reboot: false,
            pending_confirm_eac_boot: false,
            reboot_assessment: reboot::Assessment::default(),
            last_run_upgraded_packages: Vec::new(),
            settings: Settings::default(),
            expert_open: false,
            distro_kind: DistroKind::Debian,
            logo: crisp::distro_brand_images(DistroKind::Debian).0,
            logo_checking: crisp::distro_brand_images(DistroKind::Debian).1,
            wordmark: crisp::distro_wordmark(DistroKind::Debian),
            window_title_distro: None,
            installed: None,
            fonts_given: false,
            config_path: None,
            language_override: None,
            last_lang,
            last_saved_config: None,
            cachyos_mirrors: Vec::new(),
            arch_multilib_mirrors: Vec::new(),
            mirrors_ranked_at: None,
            cachyos_mirror_rtt_ms: None,
            ranking_mirrors: false,
            live_source: None,
            live_loading: false,
            live_load_rx: None,
            live_load_is_full_refresh: false,
            pending_force_refresh: false,
            unified_extras: actions::UnifiedUpdateExtras::default(),
            self_update_available: None,
            self_update_checked: false,
            self_update_checking: false,
            self_update_installing: false,
            self_update_error: None,
            action_runner: ActionRunner::new(),
            #[cfg(test)]
            capture_actions: false,
            #[cfg(test)]
            captured_actions: Vec::new(),
            frames: 0,
            measure: None,
        }
    }

    /// Switches the detected host distribution and refreshes the brand emblem & checking image.
    /// Keeps untouched `debian-logo.png` on `DistroKind::Debian` and loads the full-color distro
    /// SVG for every non-Debian distribution or official Ubuntu flavor.
    pub fn set_distro_kind(&mut self, kind: DistroKind) {
        self.distro_kind = kind;
        let (logo, logo_checking) = crisp::distro_brand_images(kind);
        self.logo = logo;
        self.logo_checking = logo_checking;
        self.wordmark = crisp::distro_wordmark(kind);
    }

    /// Binds the detected host [`DistroProfile`] and refreshes the distribution brand emblem.
    pub fn set_distro_profile(&mut self, profile: DistroProfile) {
        self.set_distro_kind(profile.kind);
        self.distro_profile = Some(profile);
    }

    /// Evaluates whether RustGuard `AptPlanExec` requires explicit `WarnGate` consent on the
    /// detected host [`DistroProfile`] (e.g. `franken-mixed-sources` or `unknown-distro`).
    #[must_use]
    pub fn apt_mixed_archives_warn_gate(&self) -> Option<(&'static str, String)> {
        let profile = self.distro_profile.as_ref()?;
        match debian_update_core::shield::evaluate_shield::<debian_update_core::shield::AptPlanExec>(
            profile,
        ) {
            debian_update_core::shield::ShieldVerdict::WarnGate {
                warn_code, reason, ..
            } => Some((warn_code, reason)),
            _ => None,
        }
    }

    fn apply_allow_mixed_to_helper_request(req: &mut HelperRequest, allow: bool) {
        match req {
            HelperRequest::ApplyPlan {
                allow_mixed_archives,
                full_upgrade,
                ..
            } => {
                *allow_mixed_archives = allow;
                if allow {
                    *full_upgrade = false;
                }
            }
            HelperRequest::Install {
                allow_mixed_archives,
                ..
            }
            | HelperRequest::Remove {
                allow_mixed_archives,
                ..
            }
            | HelperRequest::InstallHeldSafe {
                allow_mixed_archives,
                ..
            }
            | HelperRequest::InstallLocalDeb {
                allow_mixed_archives,
                ..
            } => {
                *allow_mixed_archives = allow;
            }
            _ => {}
        }
    }

    fn dispatch_apt_helper_action(&mut self, ctx: &egui::Context, mut req: HelperRequest) {
        if let Some((warn_code, reason)) = self.apt_mixed_archives_warn_gate() {
            if !self.settings.allow_mixed_archives {
                self.pending_mixed_archive_gate = Some(PendingMixedArchiveGate {
                    warn_code,
                    reason,
                    action: PendingMixedArchiveAction::Helper(req),
                });
                ctx.request_repaint();
                return;
            }
            Self::apply_allow_mixed_to_helper_request(&mut req, true);
        }
        self.dispatch_action(ctx, ActionRequest::Helper(req));
    }

    fn resume_mixed_archive_action(
        &mut self,
        ctx: &egui::Context,
        action: PendingMixedArchiveAction,
        permanent: bool,
    ) {
        match action {
            PendingMixedArchiveAction::TriggerApplyPlan => {
                if !permanent {
                    self.allow_mixed_archives_once = true;
                }
                self.trigger_apply_plan(ctx);
            }
            PendingMixedArchiveAction::ExecuteUnifiedUpdate { safe_held_order } => {
                if !permanent {
                    self.allow_mixed_archives_once = true;
                }
                self.execute_unified_update(safe_held_order, ctx);
            }
            PendingMixedArchiveAction::InstallHeldSafe { package } => {
                if !permanent {
                    self.allow_mixed_archives_once = true;
                }
                self.trigger_install_held_safe(package, ctx);
            }
            PendingMixedArchiveAction::Helper(mut req) => {
                Self::apply_allow_mixed_to_helper_request(&mut req, true);
                self.dispatch_action(ctx, ActionRequest::Helper(req));
            }
            PendingMixedArchiveAction::InstallQueue(mut items) => {
                for (_, req) in &mut items {
                    if let ActionRequest::Helper(h) = req {
                        Self::apply_allow_mixed_to_helper_request(h, true);
                    }
                }
                self.start_install_queue_unchecked(ctx, items);
            }
            PendingMixedArchiveAction::None => {
                if permanent {
                    self.push_toast(
                        ctx,
                        overlays::ToastTone::Info,
                        "Mixed release archives enabled in Settings. Retry your action when ready.",
                    );
                } else {
                    self.allow_mixed_archives_once = true;
                    self.push_toast(
                        ctx,
                        overlays::ToastTone::Info,
                        "Mixed release archives allowed for your next action. Retry when ready.",
                    );
                }
            }
        }
    }

    /// Paints the current distribution emblem into `rect` (used by the sidebar and About modal).
    pub fn paint_distro_emblem(
        &mut self,
        ui: &Ui,
        rect: Rect,
        tint: egui::Color32,
    ) -> Option<Rect> {
        let logo_w = self.logo.size_at(rect.height()).x;
        let at = Rect::from_min_size(
            pos2(rect.center().x - logo_w / 2.0, rect.top()),
            vec2(logo_w, rect.height()),
        );
        self.logo.paint(ui, at, tint)
    }

    /// Human-readable detected OS label for the About modal.
    #[must_use]
    pub fn detected_os_label(&self) -> String {
        if let Some(sys) = self
            .model
            .facts
            .system
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            return sys.to_owned();
        }
        self.distro_kind.display_name().to_owned()
    }

    /// Constructs a live read-only window backed by the host system (`SysRoot::real()`,
    /// `SystemRunner`) and persistent `config.json` settings.
    pub fn new_live() -> App {
        let root = SysRoot::real();
        let runner = SystemRunner;
        let config_path = config::default_config_path();
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let username = std::env::var("USER")
            .ok()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| "user".to_owned());
        Self::new_live_with(root, &runner, config_path, home, None, username)
    }

    /// Constructs a live read-only window that opens immediately using cached `status.json`.
    ///
    /// When the cached `status.json` is fresh (< 1 hour old) and `/var/lib/dpkg/status` has not
    /// changed since, startup populates Overview and Updates directly from the cache and only
    /// loads lightweight local page models in the background (skipping `debian-update-check`,
    /// `apt-get`, `flatpak remote-ls --updates`, and remote extras). Otherwise it runs the full
    /// background refresh (0 idle wakeups).
    pub fn new_live_async(ctx: egui::Context) -> App {
        let root = SysRoot::real();
        let config_path = config::default_config_path();
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let username = std::env::var("USER")
            .ok()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| "user".to_owned());

        let distro_profile = DistroProfile::detect(&root);
        let distro_kind = distro_profile.kind;
        let cfg = config_path
            .as_deref()
            .map(|p| config::load_config_for_distro(p, distro_kind))
            .unwrap_or_else(|| GuiConfig::default_for_distro(distro_kind));
        let i18n = I18n::detect(cfg.language_override.as_deref());
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let facts = load_live_facts(&root, &SystemRunner);
        let startup = crate::model::resolve_startup_model(&root, facts, now_secs, false);

        let mut app = App::new(i18n, startup.model);
        app.clear_sample_data_for_live();
        app.set_distro_profile(distro_profile);
        app.settings = cfg.settings.clone();
        app.language_override = cfg.language_override.clone();
        app.cachyos_mirrors = cfg.cachyos_mirrors.clone();
        app.arch_multilib_mirrors = cfg.arch_multilib_mirrors.clone();
        app.mirrors_ranked_at = cfg.mirrors_ranked_at;
        app.cachyos_mirror_rtt_ms = cfg.cachyos_mirror_rtt_ms;
        app.kernels_cachyos_state.active_mirror_summary = Some(app.active_cachyos_mirror_summary());
        app.last_lang = app.i18n.lang();
        app.config_path = config_path;
        app.last_saved_config = Some(cfg);
        app.live_source = Some(LiveSource {
            root,
            home,
            txlog_state_dir: None,
            username,
        });
        app.start_live_refresh_async(&ctx, startup.needs_update_refresh);
        app.trigger_check_self_update(&ctx, false);
        app
    }

    /// Constructs a live read-only window over explicit `root`, `runner`, and `config_path`.
    ///
    /// Restores persisted [`GuiConfig`] (if `config_path` is provided), loads read-only [`Model`]
    /// and [`live::LiveData`], and never mutates the system.
    pub fn new_live_with(
        root: SysRoot,
        runner: &dyn CommandRunner,
        config_path: Option<PathBuf>,
        home: Option<PathBuf>,
        txlog_state_dir: Option<PathBuf>,
        username: String,
    ) -> App {
        let distro_profile = DistroProfile::detect(&root);
        let distro_kind = distro_profile.kind;
        let cfg = config_path
            .as_deref()
            .map(|p| config::load_config_for_distro(p, distro_kind))
            .unwrap_or_else(|| GuiConfig::default_for_distro(distro_kind));
        let i18n = I18n::detect(cfg.language_override.as_deref());
        let facts = load_live_facts(&root, runner);
        let model = Model::load(runner, facts);

        let mut app = App::new(i18n, model);
        app.clear_sample_data_for_live();
        app.set_distro_profile(distro_profile);
        app.settings = cfg.settings.clone();
        app.language_override = cfg.language_override.clone();
        app.cachyos_mirrors = cfg.cachyos_mirrors.clone();
        app.arch_multilib_mirrors = cfg.arch_multilib_mirrors.clone();
        app.mirrors_ranked_at = cfg.mirrors_ranked_at;
        app.cachyos_mirror_rtt_ms = cfg.cachyos_mirror_rtt_ms;
        app.kernels_cachyos_state.active_mirror_summary = Some(app.active_cachyos_mirror_summary());
        app.last_lang = app.i18n.lang();
        app.config_path = config_path;
        app.last_saved_config = Some(cfg);

        let data = live::load_live_data(
            &root,
            runner,
            home.as_deref(),
            txlog_state_dir.as_deref(),
            &username,
        );
        app.apply_live_data(data);
        if let Some(sim) = app.model.sim() {
            app.held_judgements = live::load_live_held_judgements(
                &root,
                runner,
                home.as_deref(),
                &sim.kept_back,
                &sim.phased,
            );
        }
        app.live_source = Some(LiveSource {
            root,
            home,
            txlog_state_dir,
            username,
        });
        app
    }

    /// Returns true when the window is backed by a real or test live [`SysRoot`].
    pub fn is_live(&self) -> bool {
        self.live_source.is_some()
    }

    /// Clears built-in preview/sample data when running in live mode so Curated Apps, History,
    /// Software, and Held back never act on or display stale demo entries before Stage 1 completes.
    fn clear_sample_data_for_live(&mut self) {
        self.held_judgements.clear();
        self.curated_desktop = None;
        self.curated_gaming_apps.clear();
        self.curated_dmem_probe = None;
        self.installed_apt_versions.clear();
        self.installed_flatpaks.clear();
        self.installed_opt_bundles.clear();
        self.extrepos.clear();
        self.debget_pkgs.clear();
        self.tx_history.clear();
        self.appimages.clear();
        self.tweak_statuses.clear();
        self.failed_services.clear();
        self.hardware_groups.clear();
        self.conffiles_previews.clear();
        self.pci_nvidia_gpus.clear();
    }

    /// Binds a read-only [`live::LiveData`] snapshot onto the window's page models.
    pub fn apply_live_data(&mut self, data: live::LiveData) {
        self.set_distro_profile(data.distro_profile.clone());
        self.kernels_model = data.kernels;
        self.nvidia_model = data.nvidia;
        self.pci_nvidia_gpus = data.pci_nvidia_gpus;
        self.nvidia_full_model = data.nvidia_full;
        self.software_model = data.software;
        self.curated_desktop = Some(data.curated_desktop);
        self.curated_gaming_apps = data.curated_gaming_apps;
        self.curated_dmem_probe = Some(data.dmem_probe);
        self.installed_apt_versions = data.installed_apt_versions;
        self.installed_flatpaks = data.installed_flatpaks;
        self.installed_opt_bundles = data.installed_opt_bundles;
        self.extrepos = data.extrepos;
        self.debget_pkgs = data.debget_pkgs;
        self.tx_history = data.tx_history;
        self.doctor_report = data.doctor;
        self.sources_report = data.sources;
        self.conffiles_scan = data.conffiles;
        self.conffiles_previews = data.conffile_previews;
        self.tweak_statuses = data.tweaks;
        self.firewall_status = data.firewall;
        self.failed_services = data.failed_services;
        self.hardware_groups = data.hardware_groups;
        self.multilib_report = data.multilib;
        self.recompute_multilib_recommendations();
        self.amd_graphics = data.amd_graphics;
        self.grub_cmdline_editor
            .sync_from_live(&data.bootloader.grub_cmdline_default);
        self.limine_wizard.refresh_readonly();
        self.limine_customizer.sync_from_live(
            &data.bootloader.limine_zone1,
            &data.bootloader.installed_non_eac_kernels,
        );
        self.sdboot_wizard.refresh_readonly();
        self.sdboot_customizer.sync_from_live(
            &data.bootloader.sdboot_config,
            &data.bootloader.sdboot_installed_kernels,
        );
        self.refind_wizard.refresh_readonly();
        self.refind_customizer.sync_from_live(
            &data.bootloader.refind_config,
            &data.bootloader.refind_installed_kernels,
        );
        self.kernels_model.eac = data.bootloader.eac.clone();
        self.bootloader = data.bootloader;
        self.disks_model = data.disks;
        self.printers_report = data.printers;
        self.snapshots_model = data.snapshots;
        self.firmware_model = data.firmware;
        self.appimages = data.appimages;
        self.appimage_fuse = data.appimage_fuse;
        self.reboot_assessment = data.reboot_assessment;
        self.readonly_probes_policy = data.readonly_probes_policy;
    }

    pub fn open_readonly_probes_dialog(&mut self) {
        let initial = if self.readonly_probes_policy.is_empty() {
            debian_update_core::readonly_probes::ProbeCategory::ALL
                .into_iter()
                .collect()
        } else {
            self.readonly_probes_policy.enabled.clone()
        };
        self.readonly_probes_dialog = Some(initial);
    }

    pub fn dispatch_readonly_probes_config(&mut self, ctx: &egui::Context, categories: String) {
        self.settings.readonly_probes_prompt_dismissed = true;
        self.persist_config();
        self.dispatch_action(
            ctx,
            ActionRequest::Helper(HelperRequest::ConfigureReadonlyProbes { categories }),
        );
    }

    pub fn is_live_session(&self) -> bool {
        self.live_source.is_some()
    }

    pub fn persist_config(&mut self) {
        self.persist_config_if_changed();
    }

    fn build_post_update_advice(&self) -> reboot::Assessment {
        let mut advice = self.reboot_assessment.clone();
        let mut extra_pkgs: BTreeSet<String> = advice.packages.iter().cloned().collect();
        let mut session_pkgs: BTreeSet<String> = advice.session_packages.iter().cloned().collect();
        let mut reasons: BTreeSet<reboot::Reason> = advice.reasons.iter().copied().collect();

        for raw in &self.last_run_upgraded_packages {
            let base = raw.split_once(':').map_or(raw.as_str(), |(n, _)| n);
            if base.starts_with("linux-image-") {
                reasons.insert(reboot::Reason::Kernel);
                extra_pkgs.insert(base.to_owned());
            }
            if reboot::CORE_PACKAGES.contains(&base) {
                reasons.insert(reboot::Reason::CorePackages);
                extra_pkgs.insert(base.to_owned());
            }
            if base == "nvidia-driver"
                || base.starts_with("nvidia-kernel-")
                || base.starts_with("cachyos-nvidia-")
            {
                reasons.insert(reboot::Reason::Driver);
                if advice.driver_version.is_empty()
                    && let Some(v) = self.kernels_model.nvidia_installed.as_ref()
                {
                    advice.driver_version = v.clone();
                }
            }
            if reboot::SESSION_PACKAGES.contains(&base) {
                session_pkgs.insert(base.to_owned());
            }
        }

        advice.reasons = reasons.into_iter().collect();
        advice.session_packages = session_pkgs.into_iter().collect();
        advice.session_restart_recommended = !advice.session_packages.is_empty();
        if !advice.reasons.is_empty() {
            advice.required = Some(true);
            advice.packages = extra_pkgs.into_iter().collect();
        } else if advice.required.is_none() {
            advice.required = Some(false);
        }
        advice
    }

    fn recompute_multilib_recommendations(&mut self) {
        let recommended: Vec<String> = multilib::recommended_multilib_packages(
            self.multilib_report.gpu_kind,
            self.multilib_include_gaming_extras,
        )
        .into_iter()
        .map(str::to_owned)
        .collect();
        let missing: Vec<String> = recommended
            .iter()
            .filter(|pkg| {
                !self
                    .multilib_report
                    .installed_i386
                    .iter()
                    .any(|p| p == *pkg)
            })
            .cloned()
            .collect();
        self.multilib_report.state = if !self.multilib_report.i386_enabled {
            MultilibState::Disabled
        } else if !self.multilib_report.has_i386_apt_lists {
            MultilibState::ArchEnabledNeedsIndexUpdate
        } else if !missing.is_empty() {
            MultilibState::ArchEnabledMissingLibs
        } else {
            MultilibState::Ready
        };
        self.multilib_report.recommended_packages = recommended;
        self.multilib_report.missing_i386 = missing;
    }

    /// Returns the current [`GuiConfig`] snapshot represented by `self.settings`, language, and
    /// persisted mirror ranking state.
    pub fn current_gui_config(&self) -> GuiConfig {
        GuiConfig {
            settings: self.settings.clone(),
            language_override: self.language_override.clone(),
            cachyos_mirrors: self.cachyos_mirrors.clone(),
            arch_multilib_mirrors: self.arch_multilib_mirrors.clone(),
            mirrors_ranked_at: self.mirrors_ranked_at,
            cachyos_mirror_rtt_ms: self.cachyos_mirror_rtt_ms,
        }
    }

    /// Formats a calm one-line summary of the active CachyOS mirror and latency (if ranked).
    pub fn active_cachyos_mirror_summary(&self) -> String {
        use debian_update_core::cachyos_mirror::{DEFAULT_CACHYOS_MIRROR, mirror_host};
        if let Some(top) = self.cachyos_mirrors.first() {
            let host = mirror_host(top).unwrap_or(top.as_str());
            if let Some(ms) = self.cachyos_mirror_rtt_ms {
                return self.i18n.fmt(
                    Key::MIRRORS_ACTIVE_RANKED,
                    &[
                        ("host", &host),
                        ("ms", &ms),
                        ("count", &self.cachyos_mirrors.len()),
                    ],
                );
            }
            return self
                .i18n
                .fmt(Key::MIRRORS_ACTIVE_DEFAULT, &[("host", &host)]);
        }
        let host = mirror_host(DEFAULT_CACHYOS_MIRROR).unwrap_or("cdn77.cachyos.org");
        self.i18n
            .fmt(Key::MIRRORS_ACTIVE_DEFAULT, &[("host", &host)])
    }

    /// Starts parallel freshness-checked mirror ranking off the UI thread (0 idle wakeups).
    pub fn request_rank_mirrors(&mut self, ctx: &egui::Context) {
        if self.ranking_mirrors {
            return;
        }
        self.ranking_mirrors = true;
        self.kernels_cachyos_state.ranking_mirrors = true;
        let cpu_level = self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
        self.dispatch_action(ctx, ActionRequest::RankMirrors { cpu_level });
        ctx.request_repaint();
    }

    /// Persists the current [`GuiConfig`] to `self.config_path`, if configured.
    pub fn save_current_config(&mut self) -> std::io::Result<()> {
        self.sync_language_override();
        let Some(path) = self.config_path.as_deref() else {
            return Ok(());
        };
        let current = self.current_gui_config();
        config::save_config(path, &current)?;
        self.last_saved_config = Some(current);
        Ok(())
    }

    /// Re-runs read-only live probes through `runner` when this [`App`] was created in live mode.
    pub fn refresh_live(&mut self, runner: &dyn CommandRunner) {
        let Some(src) = &self.live_source else {
            return;
        };
        let facts = load_live_facts(&src.root, runner);
        self.model = Model::load(runner, facts);
        self.held_judgements = self
            .model
            .sim()
            .map(|sim| {
                live::load_live_held_judgements(
                    &src.root,
                    runner,
                    src.home.as_deref(),
                    &sim.kept_back,
                    &sim.phased,
                )
            })
            .unwrap_or_default();
        self.held_judging = false;
        let data = live::load_live_data(
            &src.root,
            runner,
            src.home.as_deref(),
            src.txlog_state_dir.as_deref(),
            &src.username,
        );
        self.apply_live_data(data);
    }

    fn sync_language_override(&mut self) {
        let lang = self.i18n.lang();
        if lang != self.last_lang {
            self.language_override = Some(lang.to_owned());
            self.last_lang = lang;
        }
    }

    fn persist_config_if_changed(&mut self) {
        if self.config_path.is_none() {
            return;
        }
        self.sync_language_override();
        let current = self.current_gui_config();
        if self.last_saved_config.as_ref() != Some(&current)
            && let Some(path) = self.config_path.as_deref()
            && config::save_config(path, &current).is_ok()
        {
            self.last_saved_config = Some(current);
        }
    }

    fn handle_refresh_if_live(&mut self, ctx: &egui::Context) {
        if self.live_source.is_some() {
            // Manual page refreshes and post-install refreshes always bypass the 1-hour cache TTL.
            self.start_live_refresh_async(ctx, true);
            ctx.request_repaint();
        }
    }

    fn start_live_refresh_async(&mut self, ctx: &egui::Context, run_update_checks: bool) {
        if self.live_load_rx.is_some() {
            if run_update_checks && !self.live_load_is_full_refresh {
                self.pending_force_refresh = true;
            }
            return;
        }
        let Some(src) = self.live_source.clone() else {
            return;
        };
        let cached_held_inputs = (!run_update_checks)
            .then(|| {
                self.model
                    .sim()
                    .map(|s| (s.kept_back.clone(), s.phased.clone()))
            })
            .flatten();
        let (tx, rx) = mpsc::channel();
        self.live_load_rx = Some(rx);
        self.live_load_is_full_refresh = run_update_checks;
        self.live_loading = run_update_checks;
        self.held_judging = run_update_checks || !self.model.kept_back_packages().is_empty();
        let repaint_ctx = ctx.clone();

        let _ = thread::Builder::new()
            .name("debian-update-live-load".to_owned())
            .spawn(move || {
                let runner = SystemRunner;
                // Stage 1: fast local-only read-only probes (~0.3-0.5s) populate all pages immediately.
                let data = live::load_live_data(
                    &src.root,
                    &runner,
                    src.home.as_deref(),
                    src.txlog_state_dir.as_deref(),
                    &src.username,
                );
                let cpu_level = data.cpu_level;
                let installed_kernels = data.kernels.installed.clone();
                let installed_apt_versions = data.installed_apt_versions.clone();
                let pci_gpus = data.pci_nvidia_gpus.clone();
                let noctalia_installed_version = installed_apt_versions
                    .get("norse-noctalia-shell")
                    .or_else(|| installed_apt_versions.get("noctalia"))
                    .cloned();
                let _ = tx.send(LiveLoadUpdate::PageData(Box::new(data)));

                if !run_update_checks {
                    if let Some((kept_back, phased)) = cached_held_inputs
                        && !kept_back.is_empty()
                    {
                        live::load_live_held_judgements_streaming(
                            &src.root,
                            &runner,
                            src.home.as_deref(),
                            &kept_back,
                            &phased,
                            |judgement| {
                                let _ = tx.send(LiveLoadUpdate::HeldJudgement(judgement));
                                repaint_ctx.request_repaint();
                            },
                        );
                    }
                    let _ = tx.send(LiveLoadUpdate::HeldJudgementsFinished);
                    let extras = actions::probe_unified_update_extras(
                        &runner,
                        cpu_level,
                        &installed_kernels,
                        &installed_apt_versions,
                        &pci_gpus,
                        noctalia_installed_version.as_deref(),
                    );
                    let _ = tx.send(LiveLoadUpdate::UnifiedExtras(Box::new(extras)));
                    let _ = tx.send(LiveLoadUpdate::Finished);
                    repaint_ctx.request_repaint();
                    return;
                }
                repaint_ctx.request_repaint();

                // Stage 2: run the unprivileged user checker (updates persistent
                // `$XDG_CACHE_HOME/debian-update/apt/lists` + `status.json` without root so GUI
                // and tray stay 100% in sync), then simulate APT + Flatpak updates.
                let is_real_host = src.root.base() == std::path::Path::new("/");
                if is_real_host {
                    let checker = std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(|d| d.join("debian-update-check")))
                        .filter(|p| p.is_file())
                        .or_else(|| {
                            let sys = PathBuf::from("/usr/libexec/debian-update-check");
                            sys.is_file().then_some(sys)
                        });
                    if let Some(bin) = checker {
                        let _ = runner.run(
                            &Cmd::new(bin.to_string_lossy().into_owned())
                                .timeout(Duration::from_secs(120)),
                        );
                    }
                }
                let user_lists = is_real_host
                    .then(|| debian_update_core::apt::best_user_apt_cache(&src.root))
                    .flatten();
                let facts = load_live_facts(&src.root, &runner);
                let model = Model::load_with_lists(&runner, facts, user_lists.as_ref());
                let held_inputs = model
                    .sim()
                    .map(|sim| (sim.kept_back.clone(), sim.phased.clone()));
                let _ = tx.send(LiveLoadUpdate::ModelReady(Box::new(model)));
                repaint_ctx.request_repaint();
                if let Some((kept_back, phased)) = held_inputs
                    && !kept_back.is_empty()
                {
                    live::load_live_held_judgements_streaming(
                        &src.root,
                        &runner,
                        src.home.as_deref(),
                        &kept_back,
                        &phased,
                        |judgement| {
                            let _ = tx.send(LiveLoadUpdate::HeldJudgement(judgement));
                            repaint_ctx.request_repaint();
                        },
                    );
                }
                let _ = tx.send(LiveLoadUpdate::HeldJudgementsFinished);
                repaint_ctx.request_repaint();

                // Stage 3: passive check for installed CachyOS kernels, CachyOS NVIDIA Master, and
                // Curated Noctalia so "Update now" upgrades everything in one unified operation.
                let extras = actions::probe_unified_update_extras(
                    &runner,
                    cpu_level,
                    &installed_kernels,
                    &installed_apt_versions,
                    &pci_gpus,
                    noctalia_installed_version.as_deref(),
                );
                let _ = tx.send(LiveLoadUpdate::UnifiedExtras(Box::new(extras)));
                let _ = tx.send(LiveLoadUpdate::Finished);
                repaint_ctx.request_repaint();
            });
    }

    fn poll_live_load(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.live_load_rx.as_ref() else {
            return;
        };
        let mut updates = Vec::new();
        let mut disconnected = false;
        loop {
            match rx.try_recv() {
                Ok(upd) => updates.push(upd),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        let mut finished = disconnected;
        let mut changed = false;
        for upd in updates {
            changed = true;
            match upd {
                LiveLoadUpdate::PageData(data) => {
                    self.apply_live_data(*data);
                }
                LiveLoadUpdate::ModelReady(model) => {
                    self.model = *model;
                    self.live_loading = false;
                    let kept = self.model.kept_back_packages();
                    self.held_judgements
                        .retain(|j| kept.iter().any(|p| p == &j.package));
                    if kept.is_empty() {
                        self.held_judging = false;
                    }
                    if matches!(self.updates_view, UpdatesView::Finalizing) {
                        let advice = self.build_post_update_advice();
                        self.reboot_assessment = advice.clone();
                        self.last_run_upgraded_packages.clear();
                        self.updates_view = UpdatesView::Done {
                            advice,
                            needrestart: None,
                            open_apps: Vec::new(),
                        };
                    }
                }
                LiveLoadUpdate::HeldJudgement(judgement) => {
                    if let Some(existing) = self
                        .held_judgements
                        .iter_mut()
                        .find(|j| j.package == judgement.package)
                    {
                        *existing = judgement;
                    } else {
                        self.held_judgements.push(judgement);
                    }
                }
                LiveLoadUpdate::HeldJudgementsFinished => {
                    self.held_judging = false;
                }
                LiveLoadUpdate::UnifiedExtras(extras) => {
                    self.unified_extras = *extras;
                }
                LiveLoadUpdate::Finished => {
                    finished = true;
                }
            }
        }
        if finished {
            self.live_loading = false;
            self.held_judging = false;
            self.live_load_rx = None;
            self.live_load_is_full_refresh = false;
            if self.pending_force_refresh {
                self.pending_force_refresh = false;
                self.start_live_refresh_async(ctx, true);
            } else if matches!(self.updates_view, UpdatesView::Finalizing) {
                let advice = self.build_post_update_advice();
                self.reboot_assessment = advice.clone();
                self.last_run_upgraded_packages.clear();
                self.updates_view = UpdatesView::Done {
                    advice,
                    needrestart: None,
                    open_apps: Vec::new(),
                };
            }
            changed = true;
        }
        if changed {
            ctx.request_repaint();
        }
    }

    /// The text of a key in the window's language.
    pub fn tr(&self, key: Key) -> &'static str {
        self.i18n.get(key)
    }

    /// The mode in use: the setting, or the desktop's (dark when it says nothing).
    pub fn mode(&self, ctx: &egui::Context) -> Mode {
        match self.settings.theme {
            ThemeChoice::Dark => Mode::Dark,
            ThemeChoice::Light => Mode::Light,
            ThemeChoice::System => Mode::of(ctx.system_theme() != Some(egui::Theme::Light)),
        }
    }

    /// Installs fonts and the look when they are not there or changed.
    fn dress(&mut self, ctx: &egui::Context) {
        crate::install_i18n(ctx, self.i18n);
        if !self.fonts_given {
            fonts::install(ctx);
            self.fonts_given = true;
        }
        let now = Installed {
            tokens: Tokens::of(self.settings.look, self.mode(ctx)),
            density: self.settings.density,
            reduce_motion: self.settings.reduce_motion,
            weights: fonts::has_weights(ctx),
        };
        if self.installed != Some(now) {
            theme::install(ctx, &now.tokens, now.density, now.reduce_motion);
            self.installed = Some(now);
        }
        if self.window_title_distro != Some(self.distro_kind) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(
                crisp::distro_wordmark_name(self.distro_kind).to_owned(),
            ));
            self.window_title_distro = Some(self.distro_kind);
        }
    }

    fn active_home_dir(&self) -> Option<PathBuf> {
        self.live_source
            .as_ref()
            .and_then(|s| s.home.clone())
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
    }

    fn installed_dpkg_packages(&self) -> Vec<DpkgPackage> {
        self.installed_apt_versions
            .iter()
            .map(|(key, ver)| {
                let (name, arch) = match key.split_once(':') {
                    Some((n, a)) => (n.to_owned(), a.to_owned()),
                    None => (key.clone(), "amd64".to_owned()),
                };
                DpkgPackage {
                    source: name.clone(),
                    name,
                    version: ver.clone(),
                    arch,
                    status: "ii ".to_owned(),
                }
            })
            .collect()
    }

    fn push_toast(
        &mut self,
        ctx: &egui::Context,
        tone: overlays::ToastTone,
        msg: impl Into<String>,
    ) {
        let now = ctx.input(|i| i.time);
        let _ = self.toasts.push(tone, msg, now, 5.0);
        ctx.request_repaint();
    }

    /// Pushes an informational toast notification.
    pub fn notify_info(&mut self, ctx: &egui::Context, msg: impl Into<String>) {
        self.push_toast(ctx, overlays::ToastTone::Info, msg);
    }

    /// Forces a live update check and read-only system probe refresh (always bypassing the
    /// 1-hour startup cache TTL), or informs the user in preview mode.
    pub fn trigger_check_now(&mut self, ctx: &egui::Context) {
        if self.live_source.is_some() {
            self.start_live_refresh_async(ctx, true);
            self.trigger_check_self_update(ctx, true);
            self.push_toast(
                ctx,
                overlays::ToastTone::Info,
                "Checking for updates and refreshing system health...",
            );
        } else {
            self.push_toast(
                ctx,
                overlays::ToastTone::Info,
                "Update preview is already up to date.",
            );
        }
    }

    /// Dispatches a DebianUpdate self-update check (`force == false` honors the 6h passive TTL
    /// cache; `force == true` queries GitHub immediately).
    pub fn trigger_check_self_update(&mut self, ctx: &egui::Context, force: bool) {
        if self.self_update_checking || self.self_update_installing {
            return;
        }
        self.self_update_checking = true;
        self.self_update_error = None;
        self.dispatch_action(ctx, ActionRequest::CheckSelfUpdate { force });
    }

    /// Dispatches a 1-click verified `.deb` self-upgrade for `self.self_update_available`.
    pub fn trigger_install_self_update(&mut self, ctx: &egui::Context) {
        if self.self_update_installing {
            return;
        }
        let Some(release) = self.self_update_available.clone() else {
            return;
        };
        self.self_update_installing = true;
        self.dispatch_action(ctx, ActionRequest::InstallSelfUpdate(release));
    }

    fn dispatch_action(&mut self, ctx: &egui::Context, req: ActionRequest) {
        #[cfg(test)]
        if self.capture_actions {
            self.captured_actions.push(req);
            ctx.request_repaint();
            return;
        }
        self.action_runner.submit(req);
        ctx.request_repaint();
    }

    fn secure_boot_requires_mok_first(&self) -> Option<&'static str> {
        if self
            .model
            .facts
            .kernel
            .as_deref()
            .is_some_and(debian_update_core::eac::is_eac_kernel_release)
        {
            return None;
        }
        let sb = self.kernels_model.secureboot.as_ref()?;
        if sb.secure_boot != SecureBoot::Enabled {
            return None;
        }
        match sb.mok_state {
            MokState::Missing => Some(
                "Secure Boot is enabled and no MOK key is enrolled yet. Click 'Enroll MOK' first so your new kernel and NVIDIA modules are trusted at boot.",
            ),
            MokState::Pending => Some(
                "A MOK enrollment is pending. Reboot and complete the blue MokManager enrollment screen before installing signed kernels or NVIDIA modules.",
            ),
            MokState::Enrolled | MokState::NotNeeded | MokState::Unknown => None,
        }
    }

    fn mok_cert_path(&self) -> PathBuf {
        self.kernels_model
            .secureboot
            .as_ref()
            .and_then(|sb| sb.keypair.as_ref())
            .map(|kp| kp.cert.clone())
            .unwrap_or_else(|| PathBuf::from("/var/lib/dkms/mok.pub"))
    }

    /// Triggers a single unified update across APT, Flatpak, installed CachyOS kernels,
    /// CachyOS NVIDIA Master, and installed Curated Noctalia.
    ///
    /// When `Settings::auto_include_safe_held` is enabled on a standard upgrade and
    /// `Verdict::CanInstallNow` held-back candidates exist, RustGuard first runs ONE joint
    /// zero-removal simulation and presents a calm 2.5 s verification/cancel window.
    pub fn trigger_apply_plan(&mut self, ctx: &egui::Context) {
        let sim = match self.model.sim().cloned() {
            Some(s) => s,
            None if self.model.ready() == 0 && !self.unified_extras.is_empty() => {
                debian_update_core::apt::Simulation::default()
            }
            None => {
                self.push_toast(
                    ctx,
                    overlays::ToastTone::Warning,
                    "No valid update plan is currently loaded.",
                );
                return;
            }
        };
        if let Some((warn_code, reason)) = self.apt_mixed_archives_warn_gate()
            && !self.settings.allow_mixed_archives
            && !self.allow_mixed_archives_once
        {
            self.pending_mixed_archive_gate = Some(PendingMixedArchiveGate {
                warn_code,
                reason,
                action: PendingMixedArchiveAction::TriggerApplyPlan,
            });
            ctx.request_repaint();
            return;
        }
        let mixed_active = self.apt_mixed_archives_warn_gate().is_some();
        let full_upgrade = !mixed_active
            && matches!(
                self.model.upgrade_action,
                debian_update_core::apt::Action::FullUpgrade
            );
        if self.settings.auto_include_safe_held
            && !full_upgrade
            && !debian_update_core::update_order::select_safe_held_candidates(&self.held_judgements)
                .is_empty()
        {
            self.dispatch_action(
                ctx,
                ActionRequest::PrepareUpdateOrder {
                    baseline_sim: Box::new(sim),
                    held_judgements: self.held_judgements.clone(),
                    auto_include_safe_held: true,
                },
            );
            return;
        }
        self.execute_unified_update(None, ctx);
    }

    /// Executes the unified update immediately, optionally using a RustGuard digest-locked
    /// `(order_digest, safe_held_pkgs)` order verified in the 2.5 s window.
    pub fn execute_unified_update(
        &mut self,
        safe_held_order: Option<(String, Vec<String>)>,
        ctx: &egui::Context,
    ) {
        if let Some((warn_code, reason)) = self.apt_mixed_archives_warn_gate()
            && !self.settings.allow_mixed_archives
            && !self.allow_mixed_archives_once
        {
            self.pending_mixed_archive_gate = Some(PendingMixedArchiveGate {
                warn_code,
                reason,
                action: PendingMixedArchiveAction::ExecuteUnifiedUpdate { safe_held_order },
            });
            ctx.request_repaint();
            return;
        }
        let allow_mixed_once = std::mem::take(&mut self.allow_mixed_archives_once);
        let allow_mixed_archives = self.settings.allow_mixed_archives || allow_mixed_once;
        let sim_fallback;
        let sim = match self.model.sim() {
            Some(s) => s,
            None if self.model.ready() == 0 && !self.unified_extras.is_empty() => {
                sim_fallback = debian_update_core::apt::Simulation::default();
                &sim_fallback
            }
            None => {
                self.push_toast(
                    ctx,
                    overlays::ToastTone::Warning,
                    "No valid update plan is currently loaded.",
                );
                return;
            }
        };
        let fingerprint_hex = PlanFingerprint::from_simulation(sim).as_str().to_owned();
        let has_flatpak_updates =
            self.model.plan.rows.iter().any(|r| {
                matches!(r.part, debian_update_core::progress::Part::Flatpak) && r.count > 0
            });
        let include_flatpak = self.settings.flatpak && has_flatpak_updates;
        let include_snap = self
            .model
            .plan
            .rows
            .iter()
            .any(|r| matches!(r.part, debian_update_core::progress::Part::Snap) && r.count > 0);
        let apt_has_updates = !sim.changes.is_empty() || !sim.removals.is_empty();
        let apt_upgrades_debian_kernel =
            debian_update_core::nvidia::apt_sim_upgrades_debian_kernel(sim);
        let cachyos_kernel_track = self
            .unified_extras
            .cachyos_kernel_update
            .as_ref()
            .map(|s| s.track);
        let update_cachyos_nvidia = self.unified_extras.cachyos_nvidia_update.is_some();
        let noctalia_update_version = self
            .unified_extras
            .noctalia_update
            .as_ref()
            .map(|n| n.version.to_string());
        let update_limine_binary = self.unified_extras.limine_binary_update.is_some();
        let limine_deployed = self.bootloader.limine_deployed;

        let will_apply_cachyos_nvidia = update_cachyos_nvidia
            || (cachyos_kernel_track.is_some() && !self.pci_nvidia_gpus.is_empty());
        let defer_nvidia_dkms = apt_upgrades_debian_kernel && will_apply_cachyos_nvidia;
        let full_upgrade = if allow_mixed_archives || self.apt_mixed_archives_warn_gate().is_some()
        {
            false
        } else {
            matches!(
                self.model.upgrade_action,
                debian_update_core::apt::Action::FullUpgrade
            )
        };

        let run_step1 = safe_held_order.is_some() || apt_has_updates || include_flatpak || include_snap;
        let check_verb = if safe_held_order.is_some() {
            HelperVerb::InstallHeldSafe
        } else {
            HelperVerb::ApplyPlan
        };
        if run_step1 && safe_held_order.is_none() {
            let req = HelperRequest::ApplyPlan {
                fingerprint_hex: fingerprint_hex.clone(),
                include_flatpak,
                include_snap,
                defer_nvidia_dkms,
                full_upgrade,
                allow_mixed_archives,
            };
            if let Err(err) = core_helper::to_argv(&req) {
                self.push_toast(ctx, overlays::ToastTone::Warning, err.to_string());
                return;
            }
        }
        if run_step1 && !actions::is_helper_verb_open(check_verb, &SysRoot::real()) {
            self.push_toast(
                ctx,
                overlays::ToastTone::Info,
                actions::gate_closed_message(check_verb),
            );
            return;
        }
        self.last_run_upgraded_packages = sim.changes.iter().map(|c| c.name.clone()).collect();
        if let Some((_, ref extra_held)) = safe_held_order {
            self.last_run_upgraded_packages
                .extend(extra_held.iter().cloned());
        }
        if cachyos_kernel_track.is_some() {
            self.last_run_upgraded_packages
                .push("linux-image-cachyos".to_owned());
        }
        if will_apply_cachyos_nvidia {
            self.last_run_upgraded_packages
                .push("cachyos-nvidia-userspace-norse".to_owned());
        }
        let planned_apt =
            sim.changes.len() + safe_held_order.as_ref().map_or(0, |(_, extra)| extra.len());
        self.page = Page::Updates;
        self.updates_view = UpdatesView::Progress(
            pages::updates_states::RunProgressModel::with_planned_apt_packages(planned_apt),
        );
        self.dispatch_action(
            ctx,
            ActionRequest::RunUnifiedUpdate {
                fingerprint_hex,
                include_flatpak,
                include_snap,
                full_upgrade,
                apt_has_updates,
                apt_upgrades_debian_kernel,
                cpu_level: self.kernels_model.cpu_level,
                cachyos_kernel_track,
                update_cachyos_nvidia,
                gpus: self.pci_nvidia_gpus.clone(),
                installed_kernels: self.kernels_model.installed.clone(),
                include_i386: self.multilib_report.i386_enabled,
                noctalia_update_version,
                curated_app_updates: self.unified_extras.curated_app_updates.clone(),
                update_limine_binary,
                limine_deployed,
                sdboot_deployed: self.bootloader.sdboot_deployed,
                safe_held_order,
                allow_mixed_archives,
            },
        );
    }

    /// Installs a single `Verdict::CanInstallNow` held-back package through the 48th Polkit verb
    /// `install-held-safe` (`removals == 0` locked).
    pub fn trigger_install_held_safe(&mut self, package: String, ctx: &egui::Context) {
        if let Some((warn_code, reason)) = self.apt_mixed_archives_warn_gate()
            && !self.settings.allow_mixed_archives
            && !self.allow_mixed_archives_once
        {
            self.pending_mixed_archive_gate = Some(PendingMixedArchiveGate {
                warn_code,
                reason,
                action: PendingMixedArchiveAction::InstallHeldSafe { package },
            });
            ctx.request_repaint();
            return;
        }
        let allow_mixed_once = std::mem::take(&mut self.allow_mixed_archives_once);
        let allow_mixed_archives = self.settings.allow_mixed_archives || allow_mixed_once;
        if !actions::is_helper_verb_open(HelperVerb::InstallHeldSafe, &SysRoot::real()) {
            self.push_toast(
                ctx,
                overlays::ToastTone::Info,
                actions::gate_closed_message(HelperVerb::InstallHeldSafe),
            );
            return;
        }
        self.last_run_upgraded_packages = vec![package.clone()];
        self.page = Page::Updates;
        self.updates_view = UpdatesView::Progress(
            pages::updates_states::RunProgressModel::with_planned_apt_packages(1),
        );
        self.dispatch_action(
            ctx,
            ActionRequest::PlanAndInstallHeldSafe {
                package,
                allow_mixed_archives,
            },
        );
    }

    /// Cancels an active download/preparation update safely and returns to the plan view.
    pub fn cancel_active_update(&mut self, ctx: &egui::Context) {
        let _ = self.action_runner.cancel_active();
        self.allow_mixed_archives_once = false;
        self.updates_view = UpdatesView::Plan;
        self.push_toast(
            ctx,
            overlays::ToastTone::Info,
            "Update cancelled before package installation.",
        );
        ctx.request_repaint();
    }

    /// Triggers restarting updated systemd services through the privileged helper.
    pub fn trigger_restart_services(&mut self, units: Vec<String>, ctx: &egui::Context) {
        if units.is_empty() {
            return;
        }
        self.dispatch_action(
            ctx,
            ActionRequest::Helper(HelperRequest::RestartServices { units }),
        );
    }

    /// Opens a clear inspection dialog for a held-back package verdict.
    pub fn inspect_held_package(&mut self, package: &str, ctx: &egui::Context) {
        let Some(j) = self.held_judgements.iter().find(|j| j.package == package) else {
            self.push_toast(
                ctx,
                overlays::ToastTone::Info,
                format!("No detailed verdict recorded for '{package}'."),
            );
            return;
        };
        let mut lines = vec![format!("Package: {}", j.package)];
        if let Some(src) = &j.source {
            lines.push(format!("Source package: {src}"));
        }
        if let Some(days) = j.age_days {
            lines.push(format!("Held for: {days} day(s)"));
        }
        if let Some(why) = &j.why_not {
            lines.push(format!("APT detail: {why}"));
        }
        match &j.verdict {
            Verdict::CanInstallNow { command, .. } => {
                lines.push(format!("Safe to install now via: {command}"));
            }
            Verdict::Transition {
                transition,
                affected,
                removes,
            } => {
                lines.push(format!(
                    "Debian transition: {transition} ({affected} packages affected, {} removals avoided).",
                    removes.len()
                ));
            }
            Verdict::WouldRemove { removes } => {
                lines.push(format!("Would remove: {}", removes.join(", ")));
            }
            Verdict::RcBug { bugs } => {
                let ids: Vec<String> = bugs.iter().map(|b| format!("#{}", b.number)).collect();
                lines.push(format!("Release-critical bugs: {}", ids.join(", ")));
            }
            _ => {}
        }
        self.active_dialog = Some(overlays::DialogKind::Finished {
            title: self.i18n.fmt(Key::GUI_HELD_BACK_TITLE, &[("package", &j.package)]),
            summary: lines.join("\n"),
            details_label: self.tr(Key::GUI_COMMON_OK).to_owned(),
            close_label: self.tr(Key::GUI_COMMON_CLOSE).to_owned(),
        });
        ctx.request_repaint();
    }

    /// Triggers installing selected held-back packages through the privileged helper.
    pub fn trigger_install_held(&mut self, packages: Vec<String>, ctx: &egui::Context) {
        if packages.is_empty() {
            return;
        }
        self.dispatch_apt_helper_action(
            ctx,
            HelperRequest::Install {
                packages,
                allow_mixed_archives: self.settings.allow_mixed_archives,
            },
        );
    }

    /// Triggers an interrupted-package repair (`dpkg --configure -a` / `apt --fix-broken`) via
    /// the privileged helper.
    pub fn trigger_repair(&mut self, ctx: &egui::Context) {
        self.dispatch_action(ctx, ActionRequest::Helper(HelperRequest::Repair));
    }

    /// Triggers resolving a `/etc/...` conffile choice through the privileged helper.
    pub fn trigger_conffile_choice(
        &mut self,
        base_path: PathBuf,
        keep_mine: bool,
        ctx: &egui::Context,
    ) {
        self.dispatch_action(
            ctx,
            ActionRequest::Helper(HelperRequest::ApplyConffile {
                base_path,
                keep_mine,
            }),
        );
    }

    fn poll_background_actions(&mut self, ctx: &egui::Context) {
        if !self.action_runner.is_busy() {
            return;
        }
        let events = self.action_runner.poll();
        let mut refresh_needed = false;
        for ev in events {
            match ev {
                ActionEvent::HelperProgress(progress_ev) => {
                    if let UpdatesView::Progress(model) = &mut self.updates_view {
                        model.apply_event(&progress_ev);
                    }
                    if let Some(modal) = &mut self.kernel_progress_modal {
                        match &progress_ev {
                            debian_update_core::progress::Event::Progress { percent, .. } => {
                                let (lo, hi) = self.modal_progress_range;
                                let span = u16::from(hi.saturating_sub(lo));
                                let mapped = (u16::from(lo) + (u16::from(*percent) * span / 100))
                                    .min(98) as u8;
                                if mapped > modal.percent {
                                    modal.percent = mapped;
                                }
                            }
                            debian_update_core::progress::Event::PackageAction {
                                package,
                                action,
                            } => {
                                modal.step = format!("{action:?}: {package}");
                            }
                            _ => {}
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::ProgressToast(msg) => {
                    self.push_toast(ctx, overlays::ToastTone::Info, msg);
                }
                ActionEvent::ModalProgress {
                    title,
                    step,
                    percent,
                    soft_ceiling,
                } => {
                    if let Some(modal) = &mut self.kernel_progress_modal {
                        modal.set_milestone(title, step, percent, soft_ceiling);
                    } else {
                        self.kernel_progress_modal = Some(overlays::KernelProgressModal::new(
                            title,
                            step,
                            percent,
                            soft_ceiling,
                        ));
                    }
                    ctx.request_repaint();
                }
                ActionEvent::UnifiedStageUpdate {
                    phase,
                    label,
                    detail,
                    percent,
                    soft_ceiling,
                } => {
                    if let UpdatesView::Progress(model) = &mut self.updates_view {
                        model.apply_unified_stage(phase, label, detail, percent, soft_ceiling);
                    }
                    ctx.request_repaint();
                }
                ActionEvent::HelperFinished(outcome) => {
                    let succeeded = outcome.exit == HelperExitKind::Succeeded;
                    if succeeded
                        && matches!(
                            outcome.verb,
                            debian_update_core::helper::HelperVerb::LimineCommit
                                | debian_update_core::helper::HelperVerb::LimineApplyConfig
                        )
                    {
                        self.limine_customizer.local_wallpaper_path.clear();
                        self.limine_customizer.hash_state =
                            pages::bootloader::LimineHashCheckUiState::Ok(
                                "Limine config and BLAKE2b-512 hashes updated and enrolled."
                                    .to_owned(),
                            );
                    }
                    if succeeded
                        && matches!(
                            outcome.verb,
                            debian_update_core::helper::HelperVerb::SdbootDeploy
                                | debian_update_core::helper::HelperVerb::SdbootApplyConfig
                                | debian_update_core::helper::HelperVerb::SdbootSyncSnapper
                        )
                    {
                        self.sdboot_customizer.check_state =
                            pages::bootloader::SdbootCheckUiState::Ok(
                                "systemd-boot config, ESP pool, and BLS entries updated."
                                    .to_owned(),
                            );
                    }
                    if succeeded
                        && matches!(
                            outcome.verb,
                            debian_update_core::helper::HelperVerb::RefindDeploy
                                | debian_update_core::helper::HelperVerb::RefindApplyConfig
                        )
                    {
                        self.refind_customizer.check_state =
                            pages::bootloader::RefindCheckUiState::Ok(
                                "rEFInd config, Btrfs driver, and EAC hygiene updated.".to_owned(),
                            );
                    }
                    if self.handle_helper_finished(ctx, outcome) {
                        refresh_needed = true;
                    }
                    if !self.advance_install_queue(ctx, succeeded) {
                        self.kernel_progress_modal = None;
                        self.modal_progress_range = (84, 98);
                    }
                }
                ActionEvent::LactInstalled(outcome) => {
                    let succeeded = outcome.exit == HelperExitKind::Succeeded;
                    if self.handle_helper_finished(ctx, outcome) {
                        refresh_needed = true;
                    }
                    let has_more_queue = self.advance_install_queue(ctx, succeeded);
                    if !has_more_queue {
                        self.kernel_progress_modal = None;
                        self.modal_progress_range = (84, 98);
                    }
                    // Automatic AMD GPU Overclocking + Limine Update when LACT installs on an AMD GPU host.
                    if succeeded && !self.amd_graphics.report.gpus.is_empty() && !has_more_queue {
                        if self.bootloader.limine_enabled || self.bootloader.limine_deployed {
                            if !debian_update_core::grub::preset_active(
                                &self.limine_customizer.config.cmdline_extra,
                                debian_update_core::grub::CmdlinePresetId::AmdOverdrive,
                            ) {
                                self.limine_customizer.config.cmdline_extra =
                                    debian_update_core::grub::toggle_preset(
                                        &self.limine_customizer.config.cmdline_extra,
                                        debian_update_core::grub::CmdlinePresetId::AmdOverdrive,
                                        true,
                                    );
                                self.push_toast(
                                    ctx,
                                    overlays::ToastTone::Info,
                                    "AMD GPU detected with LACT — enabling AMD GPU overclocking and running Limine Update.",
                                );
                                self.dispatch_action(
                                    ctx,
                                    ActionRequest::ApplyLimineConfig {
                                        config: self.limine_customizer.config.clone(),
                                        local_wallpaper_path: None,
                                    },
                                );
                            }
                        } else if !debian_update_core::grub::preset_active(
                            &self.bootloader.grub_cmdline_default,
                            debian_update_core::grub::CmdlinePresetId::AmdOverdrive,
                        ) {
                            let updated = debian_update_core::grub::toggle_preset(
                                &self.bootloader.grub_cmdline_default,
                                debian_update_core::grub::CmdlinePresetId::AmdOverdrive,
                                true,
                            );
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Info,
                                "AMD GPU detected with LACT — enabling AMD GPU overclocking in GRUB.",
                            );
                            self.dispatch_action(
                                ctx,
                                ActionRequest::Helper(HelperRequest::GrubUpdateCmdline {
                                    cmdline: updated,
                                }),
                            );
                        }
                    }
                }
                ActionEvent::LimineHashChecked {
                    cancelled,
                    ok,
                    detail,
                } => {
                    if cancelled {
                        self.limine_customizer.hash_state =
                            pages::bootloader::LimineHashCheckUiState::Idle;
                        self.push_toast(
                            ctx,
                            overlays::ToastTone::Info,
                            "Administrator authentication cancelled.",
                        );
                    } else if ok {
                        self.limine_customizer.hash_state =
                            pages::bootloader::LimineHashCheckUiState::Ok(detail);
                    } else {
                        self.limine_customizer.hash_state =
                            pages::bootloader::LimineHashCheckUiState::Error(detail);
                    }
                    ctx.request_repaint();
                }
                ActionEvent::SdbootChecked {
                    cancelled,
                    ok,
                    detail,
                } => {
                    if cancelled {
                        self.sdboot_customizer.check_state =
                            pages::bootloader::SdbootCheckUiState::Idle;
                        self.push_toast(
                            ctx,
                            overlays::ToastTone::Info,
                            "Administrator authentication cancelled.",
                        );
                    } else if ok {
                        self.sdboot_customizer.check_state =
                            pages::bootloader::SdbootCheckUiState::Ok(detail);
                    } else {
                        self.sdboot_customizer.check_state =
                            pages::bootloader::SdbootCheckUiState::Error(detail);
                    }
                    ctx.request_repaint();
                }
                ActionEvent::RefindChecked {
                    cancelled,
                    ok,
                    detail,
                } => {
                    if cancelled {
                        self.refind_customizer.check_state =
                            pages::bootloader::RefindCheckUiState::Idle;
                        self.push_toast(
                            ctx,
                            overlays::ToastTone::Info,
                            "Administrator authentication cancelled.",
                        );
                    } else if ok {
                        self.bootloader.refind_signed_ok = Some(true);
                        self.refind_customizer.check_state =
                            pages::bootloader::RefindCheckUiState::Ok(detail);
                    } else {
                        self.bootloader.refind_signed_ok = Some(false);
                        self.refind_customizer.check_state =
                            pages::bootloader::RefindCheckUiState::Error(detail);
                    }
                    ctx.request_repaint();
                }
                ActionEvent::PrintersScanned(report) => {
                    self.printers_state.scanning = false;
                    self.printers_state.telemetry_loading = false;
                    self.printers_state.telemetry_loaded = true;
                    let found = report.discovered.len();
                    self.printers_report = *report;
                    self.push_toast(
                        ctx,
                        overlays::ToastTone::Info,
                        format!("Printer scan finished: {found} device(s) discovered."),
                    );
                    ctx.request_repaint();
                }
                ActionEvent::PrintersTelemetryUpdated { telemetry, log } => {
                    self.printers_state.telemetry_loading = false;
                    self.printers_state.telemetry_loaded = true;
                    self.printers_report.telemetry = telemetry;
                    self.printers_report.maintenance_log = log;
                    ctx.request_repaint();
                }
                ActionEvent::PrinterMaintProgress {
                    printer_name: _,
                    message,
                    percent,
                } => {
                    self.printers_state.maint_running = true;
                    self.printers_state.maint_status_error = false;
                    self.printers_state.maint_status_text = Some(message);
                    self.printers_state.maint_progress_pct = percent;
                    ctx.request_repaint();
                }
                ActionEvent::PrinterMaintFinished {
                    printer_name,
                    action_label,
                    result,
                    log,
                } => {
                    self.printers_state.maint_running = false;
                    if let Some(updated_log) = log {
                        self.printers_report.maintenance_log = updated_log;
                    }
                    match result {
                        Ok(msg) => {
                            self.printers_state.maint_status_error = false;
                            self.printers_state.maint_progress_pct = 100;
                            self.printers_state.maint_status_text = Some(msg.clone());
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Success,
                                format!("{action_label} ({printer_name}): {msg}"),
                            );
                        }
                        Err(err) => {
                            self.printers_state.maint_status_error = true;
                            self.printers_state.maint_status_text = Some(err.clone());
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Warning,
                                format!("{action_label} failed ({printer_name}): {err}"),
                            );
                        }
                    }
                    if self.live_source.is_some() && !self.printers_report.configured.is_empty() {
                        self.printers_state.telemetry_loading = true;
                        self.dispatch_action(
                            ctx,
                            ActionRequest::ProbePrintersTelemetry(
                                self.printers_report.configured.clone(),
                            ),
                        );
                    }
                    ctx.request_repaint();
                }
                ActionEvent::ScannersDiscovered(result) => {
                    self.printers_state.scanner_discovering = false;
                    match result {
                        Ok(list) => {
                            let count = list.len();
                            self.printers_state.scanners = list;
                            self.printers_state.selected_scanner_idx = 0;
                            self.printers_state.scan_error = None;
                            self.printers_state.scan_status = Some(if count == 0 {
                                "No SANE scanners found.".to_owned()
                            } else {
                                format!("Found {count} scanner(s).")
                            });
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Info,
                                format!("Scanner search finished: {count} device(s) found."),
                            );
                        }
                        Err(err) => {
                            self.printers_state.scan_error = Some(err.clone());
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Warning,
                                format!("Scanner discovery failed: {err}"),
                            );
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::ScanPageFinished(result) => {
                    self.printers_state.scan_in_progress = false;
                    match result {
                        Ok(img) => {
                            let w = img.width;
                            let h = img.height;
                            self.printers_state.push_scanned_page(img);
                            self.printers_state.scan_error = None;
                            self.printers_state.scan_status = Some(format!(
                                "Captured page {} ({w}x{h} px).",
                                self.printers_state.scanned_pages.len()
                            ));
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Success,
                                format!(
                                    "Scanned page {} ({w}x{h} px).",
                                    self.printers_state.scanned_pages.len()
                                ),
                            );
                        }
                        Err(err) => {
                            self.printers_state.scan_error = Some(err.clone());
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Warning,
                                format!("Scan failed: {err}"),
                            );
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::ScanSaveFinished(result) => {
                    self.printers_state.scan_saving = false;
                    match result {
                        Ok(paths) => {
                            let summary = if paths.len() == 1 {
                                format!("Saved {}", paths[0].display())
                            } else {
                                format!("Saved {} file(s).", paths.len())
                            };
                            self.printers_state.scan_error = None;
                            self.printers_state.scan_status = Some(summary.clone());
                            self.push_toast(ctx, overlays::ToastTone::Success, summary);
                        }
                        Err(err) => {
                            self.printers_state.scan_error = Some(err.clone());
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Warning,
                                format!("Save failed: {err}"),
                            );
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::HyprlandNoctaliaFinished(outcome) => {
                    self.kernel_progress_modal = None;
                    if let Some(desktop) = self.curated_desktop.as_mut() {
                        desktop.installing_hyprland_noctalia = false;
                    }
                    let _ = self.handle_helper_finished(ctx, outcome);
                    // Always refresh live state and status.json after a multi-stage Hyprland +
                    // Noctalia flow (Stage 1 APT may have succeeded even if Stage 2 failed).
                    refresh_needed = true;
                    ctx.request_repaint();
                }
                ActionEvent::AptSearchResults { query, hits } => {
                    self.software_state.apt_searching = false;
                    match hits {
                        Ok(list) => {
                            self.software_state.apt_error = None;
                            self.software_state.apt_results = list;
                        }
                        Err(err) => {
                            self.software_state.apt_results.clear();
                            self.software_state.apt_error = Some(err.clone());
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Warning,
                                format!("APT search ({query}): {err}"),
                            );
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::FlatpakSearchResults { query, hits } => {
                    self.software_state.flatpak_searching = false;
                    match hits {
                        Ok(list) => {
                            self.software_state.flatpak_error = None;
                            self.software_state.flatpak_results = list;
                        }
                        Err(err) => {
                            self.software_state.flatpak_results.clear();
                            self.software_state.flatpak_error = Some(err.clone());
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Warning,
                                format!("Flathub search ({query}): {err}"),
                            );
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::FlatpakOpFinished { label, result } => {
                    let succeeded = result.is_ok();
                    match result {
                        Ok(msg) => {
                            if self.pending_install_queue.is_empty() {
                                self.push_toast(ctx, overlays::ToastTone::Success, msg);
                            }
                            refresh_needed = true;
                        }
                        Err(err) => {
                            self.push_toast(
                                ctx,
                                overlays::ToastTone::Warning,
                                format!("{label}: {err}"),
                            );
                        }
                    }
                    if !self.advance_install_queue(ctx, succeeded) {
                        self.kernel_progress_modal = None;
                        self.modal_progress_range = (84, 98);
                    }
                }
                ActionEvent::UserTweakFinished {
                    id,
                    applied,
                    result,
                } => match result {
                    Ok(updated) => {
                        let verb = if applied { "Applied" } else { "Reverted" };
                        let title = tweak_spec(id).title;
                        self.push_toast(
                            ctx,
                            overlays::ToastTone::Success,
                            format!("{verb} {title} ({}).", updated.resolved_path.display()),
                        );
                        for status in &mut self.tweak_statuses {
                            if status.spec.id == id {
                                status.state = updated.state.clone();
                            }
                        }
                        refresh_needed = true;
                    }
                    Err(err) => {
                        self.push_toast(ctx, overlays::ToastTone::Warning, err);
                    }
                },
                ActionEvent::DoctorUserFixFinished { finding_id, result } => match result {
                    Ok(msg) => {
                        self.push_toast(ctx, overlays::ToastTone::Success, msg);
                        refresh_needed = true;
                    }
                    Err(err) => {
                        self.push_toast(
                            ctx,
                            overlays::ToastTone::Warning,
                            format!("Fix for {finding_id}: {err}"),
                        );
                    }
                },
                ActionEvent::ServiceInspected { unit, result } => {
                    let summary = match result {
                        Ok(text) => text,
                        Err(err) => err,
                    };
                    self.active_dialog = Some(overlays::DialogKind::Finished {
                        title: self
                            .i18n
                            .fmt(Key::GUI_SERVICE_STATUS_TITLE, &[("unit", &unit)]),
                        summary,
                        details_label: self.tr(Key::GUI_COMMON_OK).to_owned(),
                        close_label: self.tr(Key::GUI_COMMON_CLOSE).to_owned(),
                    });
                    ctx.request_repaint();
                }
                ActionEvent::AppImageOpFinished { label, result } => match result {
                    Ok(msg) => {
                        self.push_toast(ctx, overlays::ToastTone::Success, msg);
                        refresh_needed = true;
                    }
                    Err(err) => {
                        self.push_toast(
                            ctx,
                            overlays::ToastTone::Warning,
                            format!("{label}: {err}"),
                        );
                    }
                },
                ActionEvent::HyprlandConfigDeployed { result } => match result {
                    Ok(msg) => {
                        self.push_toast(ctx, overlays::ToastTone::Success, msg);
                    }
                    Err(err) => {
                        self.push_toast(ctx, overlays::ToastTone::Warning, err);
                    }
                },
                ActionEvent::NoctaliaLatestChecked { result } => {
                    if let Some(desktop) = self.curated_desktop.as_mut() {
                        desktop.checking_noctalia_latest = false;
                        match result {
                            Ok(release) => {
                                desktop.noctalia_check_error = None;
                                desktop.pairing = noctalia_sync::assess_hyprland_noctalia_pairing(
                                    desktop.pairing.installed_hyprland.as_deref(),
                                    desktop.pairing.installed_noctalia.as_deref(),
                                    Some(&release),
                                );
                                let msg = format!(
                                    "Latest Noctalia upstream release: {} (target: v{}).",
                                    release.tag_name, desktop.pairing.target_noctalia
                                );
                                self.push_toast(ctx, overlays::ToastTone::Success, msg);
                            }
                            Err(err) => {
                                desktop.noctalia_check_error = Some(err.clone());
                                self.push_toast(
                                    ctx,
                                    overlays::ToastTone::Warning,
                                    format!("Noctalia release check failed: {err}"),
                                );
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::CachyOsMirrorChecked { result } => {
                    self.kernels_cachyos_state.checking_mirror = false;
                    match result {
                        Ok(status) => {
                            let msg = format!(
                                "CachyOS {} available: {} ({})",
                                status.track.label(),
                                status.version,
                                status.winning_repo
                            );
                            self.kernels_cachyos_state.mirror_error = None;
                            self.kernels_cachyos_state.mirror_status = Some(status);
                            self.push_toast(ctx, overlays::ToastTone::Success, msg);
                        }
                        Err(err) => {
                            self.kernels_cachyos_state.mirror_status = None;
                            self.kernels_cachyos_state.mirror_error = Some(err.clone());
                            self.push_toast(ctx, overlays::ToastTone::Warning, err);
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::MirrorsRanked {
                    cachyos,
                    arch_multilib,
                    ranked_at_unix,
                } => {
                    self.ranking_mirrors = false;
                    self.kernels_cachyos_state.ranking_mirrors = false;
                    if !arch_multilib.ranked_urls.is_empty() {
                        self.arch_multilib_mirrors = arch_multilib.ranked_urls;
                    }
                    if !cachyos.ranked_urls.is_empty() {
                        let top_host = cachyos
                            .probes
                            .first()
                            .map(|p| p.host.clone())
                            .unwrap_or_else(|| "cdn77.cachyos.org".to_owned());
                        let top_ms = cachyos.probes.first().and_then(|p| p.rtt_ms).unwrap_or(0);
                        let count = cachyos.ranked_urls.len();
                        self.cachyos_mirrors = cachyos.ranked_urls;
                        self.cachyos_mirror_rtt_ms = Some(top_ms);
                        self.mirrors_ranked_at = Some(ranked_at_unix);
                        self.kernels_cachyos_state.active_mirror_summary =
                            Some(self.active_cachyos_mirror_summary());
                        let _ = self.save_current_config();
                        let msg = self.i18n.fmt(
                            Key::MIRRORS_RANKED_TOAST,
                            &[
                                ("host", &top_host),
                                ("ms", &top_ms.to_string()),
                                ("count", &count.to_string()),
                            ],
                        );
                        self.push_toast(ctx, overlays::ToastTone::Success, msg);
                    } else {
                        let msg = self.i18n.get(Key::MIRRORS_RANK_NONE_TOAST).to_owned();
                        self.push_toast(ctx, overlays::ToastTone::Warning, msg);
                    }
                    ctx.request_repaint();
                }
                ActionEvent::RebootResult(res) => match res {
                    Ok(()) => {
                        self.push_toast(
                            ctx,
                            overlays::ToastTone::Info,
                            "Restarting your computer...",
                        );
                    }
                    Err(err) => {
                        self.push_toast(ctx, overlays::ToastTone::Warning, err);
                    }
                },
                ActionEvent::SelfUpdateChecked { force, result } => {
                    self.self_update_checking = false;
                    match result {
                        Ok(release) => {
                            self.self_update_checked = true;
                            self.self_update_error = None;
                            self.self_update_available = release;
                            if force {
                                if let Some(rel) = &self.self_update_available {
                                    let msg = self.i18n.fmt(
                                        Key::GUI_SELF_UPDATE_AVAILABLE,
                                        &[("version", &rel.display_version)],
                                    );
                                    self.push_toast(ctx, overlays::ToastTone::Info, msg);
                                } else {
                                    let msg = self.tr(Key::GUI_SELF_UPDATE_STATUS_UP_TO_DATE);
                                    self.push_toast(ctx, overlays::ToastTone::Info, msg);
                                }
                            }
                        }
                        Err(err) => {
                            self.self_update_error = Some(err.clone());
                            if force {
                                let msg = self
                                    .i18n
                                    .fmt(Key::GUI_SELF_UPDATE_STATUS_ERROR, &[("reason", &err)]);
                                self.push_toast(ctx, overlays::ToastTone::Warning, msg);
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                ActionEvent::SelfUpdateInstalled { version, outcome } => {
                    self.self_update_installing = false;
                    self.kernel_progress_modal = None;
                    self.modal_progress_range = (84, 98);
                    if outcome.exit == HelperExitKind::Succeeded {
                        self.self_update_available = None;
                        self.self_update_checked = true;
                        self.self_update_error = None;
                        let msg = self.i18n.fmt(
                            Key::GUI_SELF_UPDATE_INSTALLED_TOAST,
                            &[("version", &version)],
                        );
                        self.push_toast(ctx, overlays::ToastTone::Success, msg);
                        refresh_needed = true;
                    } else {
                        let _ = self.handle_helper_finished(ctx, outcome);
                    }
                    ctx.request_repaint();
                }
                ActionEvent::UpdateOrderPrepared(order) => {
                    if order.safe_held_pkgs.is_empty() {
                        if let Some(reason) = order.joint_fallback_reason {
                            self.push_toast(ctx, overlays::ToastTone::Info, reason);
                        }
                        self.execute_unified_update(None, ctx);
                    } else {
                        let duration_ms = order
                            .countdown_ms
                            .max(debian_update_core::update_order::SAFE_HELD_COUNTDOWN_MS);
                        self.page = Page::Updates;
                        self.updates_view = UpdatesView::VerifyingOrder(PendingOrderCountdown {
                            order: *order,
                            started_at: std::time::Instant::now(),
                            duration_ms,
                        });
                        ctx.request_repaint();
                    }
                }
            }
        }
        if refresh_needed {
            self.handle_refresh_if_live(ctx);
        }
        if self.action_runner.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }

    fn handle_helper_finished(&mut self, ctx: &egui::Context, outcome: HelperRunOutcome) -> bool {
        match outcome.exit {
            HelperExitKind::Succeeded => {
                if matches!(self.updates_view, UpdatesView::Progress(_)) {
                    self.updates_view = if self.live_source.is_some() {
                        UpdatesView::Finalizing
                    } else {
                        UpdatesView::Plan
                    };
                }
                self.push_toast(
                    ctx,
                    overlays::ToastTone::Success,
                    format!("Completed: {}.", outcome.verb.description()),
                );
                true
            }
            HelperExitKind::PolkitDismissed => {
                if matches!(self.updates_view, UpdatesView::Progress(_)) {
                    self.updates_view = UpdatesView::Plan;
                }
                self.push_toast(
                    ctx,
                    overlays::ToastTone::Info,
                    "Administrator authentication was cancelled. Nothing was changed.",
                );
                false
            }
            HelperExitKind::GateClosed(reason) => {
                if matches!(self.updates_view, UpdatesView::Progress(_)) {
                    self.updates_view = UpdatesView::Plan;
                }
                self.push_toast(ctx, overlays::ToastTone::Info, reason);
                false
            }
            HelperExitKind::Failed { message, .. } => {
                if matches!(self.updates_view, UpdatesView::Progress(_)) {
                    self.updates_view = UpdatesView::Plan;
                }
                if message.contains("Mixed release archives") {
                    let (warn_code, reason) = self
                        .apt_mixed_archives_warn_gate()
                        .unwrap_or(("franken-mixed-sources", message));
                    self.pending_mixed_archive_gate = Some(PendingMixedArchiveGate {
                        warn_code,
                        reason,
                        action: PendingMixedArchiveAction::None,
                    });
                    ctx.request_repaint();
                    return false;
                }
                let is_plan_drift = message.contains("The plan changed");
                if is_plan_drift {
                    // Refresh live APT/dpkg plan immediately so the user sees the current packages
                    // instead of retrying with a stale fingerprint.
                    self.trigger_check_now(ctx);
                }
                let heal_actions = if is_plan_drift {
                    vec![overlays::RustGuardHealAction {
                        id: "refresh-plan".to_owned(),
                        label: "Refresh plan".to_owned(),
                        description: "Reload the latest package list so you can review and apply."
                            .to_owned(),
                    }]
                } else {
                    vec![
                        overlays::RustGuardHealAction {
                            id: "heal-dpkg".to_owned(),
                            label: "Repair packages".to_owned(),
                            description: "Run safe dpkg/APT repair via the privileged helper."
                                .to_owned(),
                        },
                        overlays::RustGuardHealAction {
                            id: "retry".to_owned(),
                            label: "Retry update".to_owned(),
                            description: "Re-run the approved update plan.".to_owned(),
                        },
                    ]
                };
                let safe_now = if is_plan_drift {
                    "Packages changed outside this window before installation started. Refreshing the update plan now; close this dialog and click Update now once ready."
                } else {
                    "Your running system and boot menu were kept safe. You can retry or run a safe repair."
                };
                self.active_dialog =
                    Some(overlays::DialogKind::Failure(overlays::RustGuardFailure {
                        cause: message,
                        safe_now: safe_now.to_owned(),
                        heal_actions,
                        allow_ask_agent: true,
                    }));
                ctx.request_repaint();
                false
            }
        }
    }

    /// Draws the whole window into `ui` (the root `Ui` of a frame).
    pub fn draw(&mut self, ui: &mut Ui) {
        self.frames += 1;
        self.dress(ui.ctx());
        self.poll_live_load(ui.ctx());
        self.poll_background_actions(ui.ctx());
        help_card::set_config(
            ui.ctx(),
            HelpCardConfig {
                enabled: self.settings.middle_click_help,
                show_tech_default: self.settings.technical,
            },
        );
        let t = theme::tokens_of(ui);
        Panel::left("sections")
            .resizable(false)
            .exact_size(size::SIDE_W)
            .frame(Frame::new().fill(t.base).inner_margin(Margin {
                left: 10,
                right: 10,
                top: 14,
                bottom: 12,
            }))
            .show(ui, |ui| self.sidebar(ui));
        let mut refresh_requested = false;
        let ctx = ui.ctx().clone();
        CentralPanel::default()
            .frame(Frame::new().fill(t.surface))
            .show(ui, |ui| match self.page {
                Page::Overview => pages::overview::show(ui, self),
                Page::Updates => pages::updates::show(ui, self),
                Page::Software => match pages::software::show_software_page(
                    ui,
                    &self.software_model,
                    &mut self.software_state,
                ) {
                    pages::software::SoftwarePageAction::None => {}
                    pages::software::SoftwarePageAction::Refresh => {
                        refresh_requested = true;
                    }
                    pages::software::SoftwarePageAction::SearchSoftware(query) => {
                        self.software_state.last_search_query = Some(query.clone());
                        self.software_state.apt_searching = true;
                        self.software_state.apt_error = None;
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::AptSearch {
                                query: query.clone(),
                            },
                        );
                        if self.software_model.flatpak_available {
                            self.software_state.flatpak_searching = true;
                            self.software_state.flatpak_error = None;
                            self.dispatch_action(&ctx, ActionRequest::FlatpakSearch { query });
                        } else {
                            self.software_state.flatpak_searching = false;
                            self.software_state.flatpak_results.clear();
                            self.software_state.flatpak_error = None;
                        }
                    }
                    pages::software::SoftwarePageAction::InstallApt(pkg) => {
                        let req = HelperRequest::Install {
                            packages: vec![pkg.clone()],
                            allow_mixed_archives: self.settings.allow_mixed_archives,
                        };
                        if debian_update_core::helper::to_argv(&req).is_ok() {
                            self.start_install_queue(
                                &ctx,
                                vec![(pkg, ActionRequest::Helper(req))],
                            );
                        } else {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Warning,
                                format!("Invalid Debian package name: {pkg}"),
                            );
                        }
                    }
                    pages::software::SoftwarePageAction::RemoveApt(pkg) => {
                        let req = HelperRequest::Remove {
                            packages: vec![pkg.clone()],
                            allow_mixed_archives: self.settings.allow_mixed_archives,
                        };
                        if debian_update_core::helper::to_argv(&req).is_ok() {
                            let installed_dpkg = self.installed_dpkg_packages();
                            let refs = [pkg.as_str()];
                            let verdict =
                                core_curated::check_hyprland_plan_lifeline(&installed_dpkg, &refs);
                            if verdict.blocked {
                                self.active_dialog = Some(overlays::DialogKind::Finished {
                                    title: self.tr(Key::GUI_PROTECTED_DESKTOP_TITLE).to_owned(),
                                    summary: format!(
                                        "{}\n\n{}",
                                        verdict.violations.join("\n"),
                                        verdict.advice.unwrap_or_default()
                                    ),
                                    details_label: self.tr(Key::GUI_COMMON_OK).to_owned(),
                                    close_label: self.tr(Key::GUI_COMMON_CLOSE).to_owned(),
                                });
                                ctx.request_repaint();
                            } else {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Info,
                                    format!("Removing {pkg} via APT..."),
                                );
                                self.dispatch_apt_helper_action(&ctx, req);
                            }
                        } else {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Warning,
                                format!("Invalid Debian package name: {pkg}"),
                            );
                        }
                    }
                    pages::software::SoftwarePageAction::InstallFlatpak(app_id) => {
                        self.start_install_queue(
                            &ctx,
                            vec![(app_id.clone(), ActionRequest::FlatpakInstall { app_id })],
                        );
                    }
                    pages::software::SoftwarePageAction::UninstallFlatpak(app_id) => {
                        self.push_toast(
                            &ctx,
                            overlays::ToastTone::Info,
                            format!("Removing {app_id} from system Flatpaks..."),
                        );
                        self.dispatch_action(&ctx, ActionRequest::FlatpakUninstall { app_id });
                    }
                    pages::software::SoftwarePageAction::InstallBatch {
                        apt_packages,
                        flatpak_apps,
                    } => {
                        let mut items: Vec<(String, ActionRequest)> = Vec::new();
                        let valid_apt: Vec<String> = apt_packages
                            .into_iter()
                            .filter(|pkg| {
                                debian_update_core::helper::to_argv(&HelperRequest::Install {
                                    packages: vec![pkg.clone()],
                                    allow_mixed_archives: false,
                                })
                                .is_ok()
                            })
                            .collect();
                        if !valid_apt.is_empty() {
                            let label = if valid_apt.len() == 1 {
                                valid_apt[0].clone()
                            } else {
                                format!("{} APT packages", valid_apt.len())
                            };
                            items.push((
                                label,
                                ActionRequest::Helper(HelperRequest::Install {
                                    packages: valid_apt,
                                    allow_mixed_archives: self.settings.allow_mixed_archives,
                                }),
                            ));
                        }
                        for app_id in flatpak_apps {
                            items.push((app_id.clone(), ActionRequest::FlatpakInstall { app_id }));
                        }
                        self.start_install_queue(&ctx, items);
                    }
                    pages::software::SoftwarePageAction::UpdateAllFlatpaks => {
                        self.push_toast(
                            &ctx,
                            overlays::ToastTone::Info,
                            "Updating all system-wide Flatpak applications...",
                        );
                        self.dispatch_action(&ctx, ActionRequest::FlatpakUpdateAll);
                    }
                },
                Page::Kernels => match pages::kernels::show_kernels_page_with_profile(
                    ui,
                    &self.kernels_model,
                    &mut self.kernels_cachyos_state,
                    self.distro_profile.as_ref(),
                ) {
                    pages::kernels::KernelPageAction::None => {}
                    pages::kernels::KernelPageAction::Refresh => {
                        refresh_requested = true;
                    }
                    pages::kernels::KernelPageAction::SelectKernel(release) => {
                        self.push_toast(
                            &ctx,
                            overlays::ToastTone::Info,
                            format!("Kernel {release} is inspected read-only."),
                        );
                    }
                    pages::kernels::KernelPageAction::SelectCachyOsTrack(track) => {
                        self.kernels_cachyos_state.selected_track = track;
                        ctx.request_repaint();
                    }
                    pages::kernels::KernelPageAction::CheckCachyOsMirror(track) => {
                        let cpu_level = self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
                        self.kernels_cachyos_state.checking_mirror = true;
                        self.kernels_cachyos_state.mirror_error = None;
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::CheckCachyOsMirror { cpu_level, track },
                        );
                    }
                    pages::kernels::KernelPageAction::RankMirrors => {
                        self.request_rank_mirrors(&ctx);
                    }
                    pages::kernels::KernelPageAction::InstallOrUpdateCachyOs { track, .. } => {
                        let needs_mok = track != actions::CachyOsTrack::Eac;
                        if needs_mok
                            && let Some(warn) = self.secure_boot_requires_mok_first()
                        {
                            self.push_toast(&ctx, overlays::ToastTone::Warning, warn);
                        } else {
                            let cpu_level =
                                self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
                            self.kernel_progress_modal = Some(overlays::KernelProgressModal::new(
                                format!("Installing CachyOS ({})", track.label()),
                                "Starting CachyOS kernel and driver bundle...",
                                4,
                                9,
                            ));
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::StageAndApplyCachyOsKernel { cpu_level, track },
                            );
                        }
                    }
                    pages::kernels::KernelPageAction::EnrollMok => {
                        let cert_path = self.mok_cert_path();
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::Helper(HelperRequest::MokEnroll { cert_path }),
                        );
                    }
                    pages::kernels::KernelPageAction::RemoveKernel(release) => {
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::Helper(HelperRequest::KernelRemove { release }),
                        );
                    }
                    pages::kernels::KernelPageAction::EacSetupGrub => {
                        let cpu_level =
                            self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
                        self.kernel_progress_modal = Some(overlays::KernelProgressModal::new(
                            "Setting up CachyOS EAC mode",
                            "Starting CachyOS EAC kernel & boot entry setup...",
                            4,
                            9,
                        ));
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::StageAndApplyCachyOsKernel {
                                cpu_level,
                                track: actions::CachyOsTrack::Eac,
                            },
                        );
                    }
                    pages::kernels::KernelPageAction::EacBootNextReboot => {
                        self.push_toast(
                            &ctx,
                            overlays::ToastTone::Info,
                            "Arming one-time UEFI BootNext for CachyOS EAC Linux v2...",
                        );
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::Helper(HelperRequest::EacBootNext { reboot: true }),
                        );
                    }
                    pages::kernels::KernelPageAction::EacRollback => {
                        self.push_toast(
                            &ctx,
                            overlays::ToastTone::Info,
                            "Removing CachyOS EAC boot entry, uninstalling EAC kernel packages, and updating GRUB (UEFI keys remain untouched)...",
                        );
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::Helper(HelperRequest::EacRollback {
                                restore_grub_shim: false,
                            }),
                        );
                    }
                },
                Page::Nvidia => match pages::nvidia::show_nvidia_page_full_with_profile(
                    ui,
                    &self.nvidia_full_model,
                    &mut self.nvidia_full_state,
                    self.distro_profile.as_ref(),
                ) {
                    pages::nvidia::NvidiaFullAction::None => {}
                    pages::nvidia::NvidiaFullAction::Refresh => {
                        refresh_requested = true;
                    }
                    pages::nvidia::NvidiaFullAction::PlanFix
                    | pages::nvidia::NvidiaFullAction::Apply => {
                        if let Some(warn) = self.secure_boot_requires_mok_first() {
                            self.push_toast(&ctx, overlays::ToastTone::Warning, warn);
                        } else {
                            let cpu_level =
                                self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
                            let include_i386 = self
                                .nvidia_full_model
                                .base
                                .multiarch
                                .as_ref()
                                .is_none_or(|m| m.i386_enabled);
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                "Preparing RustGuard-approved NVIDIA driver bundle...",
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::StageAndApplyNvidiaBundle {
                                    cpu_level,
                                    gpus: self.pci_nvidia_gpus.clone(),
                                    installed_kernels: self.kernels_model.installed.clone(),
                                    include_i386,
                                    allow_legacy_470xx: false,
                                },
                            );
                        }
                    }
                    pages::nvidia::NvidiaFullAction::EnrollMok => {
                        let cert_path = self.mok_cert_path();
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::Helper(HelperRequest::MokEnroll { cert_path }),
                        );
                    }
                },
                Page::Curated => {
                    let mut appimage_apps = std::collections::BTreeMap::new();
                    for ai in &self.appimages {
                        let is_vecpixel = ai
                            .desktop_entry
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| {
                                n.eq_ignore_ascii_case(
                                    debian_update_core::appimage::NORSE_VECPIXEL_DESKTOP_ID,
                                )
                            })
                            || ai
                                .path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| {
                                    let low = n.to_ascii_lowercase();
                                    low.contains("norsevecpixel") || low.contains("norse vecpixel")
                                });
                        if is_vecpixel {
                            let label = ai
                                .path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("AppImage")
                                .to_owned();
                            appimage_apps.insert("norse-vecpixel".to_owned(), label);
                        }
                    }
                    let installed_state = pages::curated::CuratedInstalledState {
                        apt_packages: self.installed_apt_versions.clone(),
                        flatpak_apps: self.installed_flatpaks.clone(),
                        opt_bundles: self.installed_opt_bundles.clone(),
                        appimage_apps,
                        i386_enabled: self.multilib_report.i386_enabled,
                        flatpak_available: self.software_model.flatpak_available,
                    };
                    let mut model = pages::curated::CuratedOverviewModel::new(
                        &self.extrepos,
                        &self.debget_pkgs,
                    )
                    .with_gaming_apps(
                        self.curated_gaming_apps.clone(),
                        self.curated_dmem_probe.clone(),
                    )
                    .with_installed(installed_state);
                    if let Some(desktop) = self.curated_desktop.clone() {
                        model = model.with_desktop(desktop);
                    }
                    model = model.with_distro_profile(self.distro_profile.clone());
                    match pages::curated::show_curated_page_with_profile(
                        ui,
                        &model,
                        &mut self.curated_state,
                        self.distro_profile.as_ref(),
                    ) {
                        pages::curated::CuratedPageAction::None => {}
                        pages::curated::CuratedPageAction::Refresh => {
                            refresh_requested = true;
                        }
                        pages::curated::CuratedPageAction::SearchCatalog => {
                            self.go(ui, Page::Software);
                        }
                        pages::curated::CuratedPageAction::InstallHyprlandNoctalia => {
                            let installed_dpkg = self.installed_dpkg_packages();
                            let has_terminal = ["kitty", "foot", "alacritty"].iter().any(|t| {
                                installed_dpkg.iter().any(|p| p.is_installed() && p.name == *t)
                            });
                            let mut hyprland_packages: Vec<String> =
                                if let Some(profile) = self.distro_profile.as_ref() {
                                    core_curated::hyprland_session_packages_for_distro(profile)
                                        .into_iter()
                                        .filter(|&pkg| {
                                            !(pkg == "kitty" && has_terminal)
                                                && !installed_dpkg
                                                    .iter()
                                                    .any(|p| p.is_installed() && p.name == pkg)
                                        })
                                        .map(str::to_owned)
                                        .collect()
                                } else {
                                    core_curated::hyprland_session_install_packages(&installed_dpkg)
                                        .into_iter()
                                        .map(str::to_owned)
                                        .collect()
                                };
                            let (noctalia_version, mut need_noctalia_build) = self
                                .curated_desktop
                                .as_ref()
                                .map(|d| {
                                    (
                                        d.pairing.target_noctalia.clone(),
                                        d.pairing.rebuild_needed || !d.readiness.noctalia_present,
                                    )
                                })
                                .unwrap_or_else(|| {
                                    (
                                        noctalia_sync::DEFAULT_NOCTALIA_VERSION.to_owned(),
                                        !self.installed_apt_versions.contains_key("noctalia"),
                                    )
                                });
                            // Always allow reinstalling / taking over the curated Hyprland +
                            // Noctalia v5 version even when already installed externally.
                            if hyprland_packages.is_empty() && !need_noctalia_build {
                                hyprland_packages.push("hyprland".to_owned());
                                need_noctalia_build = true;
                            }
                            if let Some(desktop) = self.curated_desktop.as_mut() {
                                desktop.installing_hyprland_noctalia = true;
                            }
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!(
                                    "Starting Hyprland + Noctalia v{noctalia_version} setup..."
                                ),
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::InstallHyprlandNoctalia {
                                    hyprland_packages,
                                    noctalia_version,
                                    need_noctalia_build,
                                },
                            );
                        }
                        pages::curated::CuratedPageAction::DeployHyprlandConfig => {
                            if let Some(home) = self.active_home_dir() {
                                let gpu = self
                                    .curated_desktop
                                    .as_ref()
                                    .map(|d| d.gpu_profile.clone())
                                    .unwrap_or(GpuProfile::SingleNvidia);
                                self.dispatch_action(
                                    &ctx,
                                    ActionRequest::DeployHyprlandConfig { home, gpu },
                                );
                            } else {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Warning,
                                    "Could not determine $HOME for config deployment.",
                                );
                            }
                        }
                        pages::curated::CuratedPageAction::ApplyCuratedConfig { app_id } => {
                            match app_id {
                                "hyprland-noctalia" | "hyprland" | "noctalia" => {
                                    if let Some(home) = self.active_home_dir() {
                                        let gpu = self
                                            .curated_desktop
                                            .as_ref()
                                            .map(|d| d.gpu_profile.clone())
                                            .unwrap_or(GpuProfile::SingleNvidia);
                                        self.dispatch_action(
                                            &ctx,
                                            ActionRequest::DeployHyprlandConfig { home, gpu },
                                        );
                                    } else {
                                        self.push_toast(
                                            &ctx,
                                            overlays::ToastTone::Warning,
                                            "Could not determine $HOME for config deployment.",
                                        );
                                    }
                                }
                                "mangohud" | "gamemode" => {
                                    if let Some(home) = self.active_home_dir() {
                                        self.dispatch_action(
                                            &ctx,
                                            ActionRequest::DeployCuratedAppConfig {
                                                home,
                                                app_id: app_id.to_owned(),
                                            },
                                        );
                                    } else {
                                        self.push_toast(
                                            &ctx,
                                            overlays::ToastTone::Warning,
                                            "Could not determine $HOME for config deployment.",
                                        );
                                    }
                                }
                                "ananicy-cpp" => {
                                    let cpu_level = self
                                        .kernels_model
                                        .cpu_level
                                        .unwrap_or(CpuLevel::Baseline);
                                    self.push_toast(
                                        &ctx,
                                        overlays::ToastTone::Info,
                                        "Syncing Ananicy-Cpp + CachyOS priority rules...",
                                    );
                                    self.dispatch_action(
                                        &ctx,
                                        ActionRequest::InstallCuratedAnanicy { cpu_level },
                                    );
                                }
                                "scx" => {
                                    let cpu_level = self
                                        .kernels_model
                                        .cpu_level
                                        .unwrap_or(CpuLevel::Baseline);
                                    self.push_toast(
                                        &ctx,
                                        overlays::ToastTone::Info,
                                        "Applying SCX sched_ext scheduler profile...",
                                    );
                                    self.dispatch_action(
                                        &ctx,
                                        ActionRequest::InstallCuratedScx { cpu_level },
                                    );
                                }
                                _ => {}
                            }
                        }
                        pages::curated::CuratedPageAction::CheckNoctaliaLatest => {
                            if let Some(desktop) = self.curated_desktop.as_mut() {
                                desktop.checking_noctalia_latest = true;
                                desktop.noctalia_check_error = None;
                            }
                            self.dispatch_action(&ctx, ActionRequest::CheckNoctaliaLatest);
                        }
                        pages::curated::CuratedPageAction::InstallEpicGamesLauncher => {
                            self.start_install_queue(
                                &ctx,
                                vec![(
                                    "Epic Games Launcher".to_owned(),
                                    ActionRequest::InstallEpicGamesLauncher,
                                )],
                            );
                        }
                        pages::curated::CuratedPageAction::InstallCachyosMangohud => {
                            let cpu_level =
                                self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
                            let is_sid = self.distro_profile.as_ref().is_none_or(|p| {
                                p.kind == DistroKind::Debian
                                    && p.base == debian_update_core::distro::DebianBase::Sid
                                    && !p.track.is_franken_mixed()
                            });
                            let label = if is_sid {
                                "MangoHud (CachyOS)"
                            } else {
                                "MangoHud"
                            };
                            self.start_install_queue(
                                &ctx,
                                vec![(
                                    label.to_owned(),
                                    ActionRequest::InstallCachyosMangohud { cpu_level },
                                )],
                            );
                        }
                        pages::curated::CuratedPageAction::InstallCachyosApp(app) => {
                            let cpu_level =
                                self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
                            self.start_install_queue(
                                &ctx,
                                vec![(
                                    app.display_name().to_owned(),
                                    ActionRequest::InstallCachyosCuratedApp { app, cpu_level },
                                )],
                            );
                        }
                        pages::curated::CuratedPageAction::InstallApt { id, packages } => {
                            if let Some(item) = self.curated_apt_action_to_queue_item(id, packages)
                            {
                                self.start_install_queue(&ctx, vec![item]);
                            }
                        }
                        pages::curated::CuratedPageAction::RemoveApt { packages, .. } => {
                            if !packages.is_empty() {
                                let installed_dpkg = self.installed_dpkg_packages();
                                let refs: Vec<&str> =
                                    packages.iter().map(String::as_str).collect();
                                let verdict = core_curated::check_hyprland_plan_lifeline(
                                    &installed_dpkg,
                                    &refs,
                                );
                                if verdict.blocked {
                                    self.active_dialog = Some(overlays::DialogKind::Finished {
                                        title: self.tr(Key::GUI_PROTECTED_HYPRLAND_TITLE).to_owned(),
                                        summary: format!(
                                            "{}\n\n{}",
                                            verdict.violations.join("\n"),
                                            verdict.advice.unwrap_or_default()
                                        ),
                                        details_label: self.tr(Key::GUI_COMMON_OK).to_owned(),
                                        close_label: self.tr(Key::GUI_COMMON_CLOSE).to_owned(),
                                    });
                                    ctx.request_repaint();
                                } else {
                                    self.push_toast(
                                        &ctx,
                                        overlays::ToastTone::Info,
                                        format!(
                                            "Removing {} via APT...",
                                            packages.join(", ")
                                        ),
                                    );
                                    self.dispatch_apt_helper_action(
                                        &ctx,
                                        HelperRequest::Remove {
                                            packages,
                                            allow_mixed_archives: self.settings.allow_mixed_archives,
                                        },
                                    );
                                }
                            }
                        }
                        pages::curated::CuratedPageAction::InstallFlatpak { app_id, .. } => {
                            self.start_install_queue(
                                &ctx,
                                vec![(app_id.clone(), ActionRequest::FlatpakInstall { app_id })],
                            );
                        }
                        pages::curated::CuratedPageAction::RemoveFlatpak { app_id, .. } => {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("Removing {app_id} from system Flatpaks (--system)..."),
                            );
                            self.dispatch_action(&ctx, ActionRequest::FlatpakUninstall { app_id });
                        }
                        pages::curated::CuratedPageAction::InstallCuratedAppImage { id } => {
                            if let Some(home) = self.active_home_dir() {
                                self.start_install_queue(
                                    &ctx,
                                    vec![(
                                        id.to_owned(),
                                        ActionRequest::InstallCuratedAppImage {
                                            home,
                                            id: id.to_owned(),
                                        },
                                    )],
                                );
                            } else {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Warning,
                                    "Could not determine $HOME for AppImage installation.",
                                );
                            }
                        }
                        pages::curated::CuratedPageAction::RemoveCuratedAppImage {
                            desktop_id,
                            ..
                        } => {
                            if let Some(home) = self.active_home_dir() {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Info,
                                    format!("Removing managed AppImage ({desktop_id})..."),
                                );
                                self.dispatch_action(
                                    &ctx,
                                    ActionRequest::RemoveCuratedAppImage { home, desktop_id },
                                );
                            }
                        }
                        pages::curated::CuratedPageAction::ShowAppGuide { title, body, .. } => {
                            self.active_dialog = Some(overlays::DialogKind::Finished {
                                title,
                                summary: body,
                                details_label: self.tr(Key::GUI_COMMON_OK).to_owned(),
                                close_label: self.tr(Key::GUI_COMMON_CLOSE).to_owned(),
                            });
                            ctx.request_repaint();
                        }
                        pages::curated::CuratedPageAction::InstallBatch(actions) => {
                            let items = self.build_curated_batch_queue(actions);
                            self.start_install_queue(&ctx, items);
                        }
                    }
                }
                Page::AppImages => match pages::appimages::show_appimages_page(
                    ui,
                    &self.appimages,
                    &self.appimage_fuse,
                ) {
                    pages::appimages::AppImagesPageAction::None => {}
                    pages::appimages::AppImagesPageAction::Refresh => {
                        refresh_requested = true;
                    }
                    pages::appimages::AppImagesPageAction::CheckUpdates => {
                        let apps = self.appimages.clone();
                        self.dispatch_action(&ctx, ActionRequest::AppImageCheckUpdates { apps });
                    }
                    pages::appimages::AppImagesPageAction::InstallAppImage(source) => {
                        if let Some(home) = self.active_home_dir() {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::AppImageInstall { home, source },
                            );
                        } else {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Warning,
                                "Could not determine $HOME for AppImage installation.",
                            );
                        }
                    }
                    pages::appimages::AppImagesPageAction::UpdateAppImage(path) => {
                        let apps: Vec<DiscoveredAppImage> = self
                            .appimages
                            .iter()
                            .filter(|a| a.path == path)
                            .cloned()
                            .collect();
                        self.dispatch_action(&ctx, ActionRequest::AppImageCheckUpdates { apps });
                    }
                    pages::appimages::AppImagesPageAction::RollBack(path) => {
                        if let Some(app) = self.appimages.iter().find(|a| a.path == path).cloned() {
                            self.dispatch_action(&ctx, ActionRequest::AppImageRollback { app });
                        } else {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Warning,
                                format!("AppImage '{}' is no longer in the list.", path.display()),
                            );
                        }
                    }
                    pages::appimages::AppImagesPageAction::AdoptManaged(source) => {
                        if let Some(home) = self.active_home_dir() {
                            if let Some(app) =
                                self.appimages.iter().find(|a| a.path == source).cloned()
                            {
                                self.dispatch_action(
                                    &ctx,
                                    ActionRequest::AppImageAdopt { home, app },
                                );
                            } else {
                                self.dispatch_action(
                                    &ctx,
                                    ActionRequest::AppImageInstall { home, source },
                                );
                            }
                        } else {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Warning,
                                "Could not determine $HOME for AppImage adoption.",
                            );
                        }
                    }
                },
                Page::Tweaks => match pages::tweaks::show_tweaks_page_with_profile(
                    ui,
                    &self.tweak_statuses,
                    &mut self.tweaks_state,
                    self.distro_profile.as_ref(),
                ) {
                    pages::tweaks::TweaksPageAction::None => {}
                    pages::tweaks::TweaksPageAction::Refresh => {
                        refresh_requested = true;
                    }
                    pages::tweaks::TweaksPageAction::Apply(id) => {
                        let blocked_reason = self.distro_profile.as_ref().and_then(|profile| {
                            match debian_update_core::shield::allows_tweak(profile, id) {
                                debian_update_core::shield::ShieldVerdict::Hide { reason }
                                | debian_update_core::shield::ShieldVerdict::HardBlock {
                                    reason,
                                    ..
                                } => Some(reason),
                                _ => None,
                            }
                        });
                        if let Some(reason) = blocked_reason {
                            self.push_toast(&ctx, overlays::ToastTone::Warning, reason);
                        } else if tweak_spec(id).scope == TweakScope::User {
                            if let Some(home) = self.active_home_dir() {
                                self.dispatch_action(
                                    &ctx,
                                    ActionRequest::ApplyUserTweak { home, id },
                                );
                            } else {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Warning,
                                    "Could not determine $HOME for user tweak.",
                                );
                            }
                        } else {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::ApplyTweak { tweak: id }),
                            );
                        }
                    }
                    pages::tweaks::TweaksPageAction::Revert(id) => {
                        let blocked_reason = self.distro_profile.as_ref().and_then(|profile| {
                            match debian_update_core::shield::allows_tweak(profile, id) {
                                debian_update_core::shield::ShieldVerdict::Hide { reason }
                                | debian_update_core::shield::ShieldVerdict::HardBlock {
                                    reason,
                                    ..
                                } => Some(reason),
                                _ => None,
                            }
                        });
                        if let Some(reason) = blocked_reason {
                            self.push_toast(&ctx, overlays::ToastTone::Warning, reason);
                        } else if tweak_spec(id).scope == TweakScope::User {
                            if let Some(home) = self.active_home_dir() {
                                self.dispatch_action(
                                    &ctx,
                                    ActionRequest::RevertUserTweak { home, id },
                                );
                            } else {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Warning,
                                    "Could not determine $HOME for user tweak revert.",
                                );
                            }
                        } else {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::RevertTweak { tweak: id }),
                            );
                        }
                    }
                },
                Page::Tools => {
                    if self.tools_page(ui, &t) {
                        refresh_requested = true;
                    }
                }
                Page::Doctor => {
                    if self.doctor_health_page(ui) {
                        refresh_requested = true;
                    }
                }
                Page::Settings => pages::settings::show(ui, self),
            });
        if refresh_requested {
            self.handle_refresh_if_live(ui.ctx());
        }
        self.persist_config_if_changed();
        theme::paint::focus_ring(ui.ctx(), &t);
        if !self.toasts.is_empty() {
            let now = ui.ctx().input(|i| i.time);
            let _ =
                overlays::show_toasts(ui.ctx(), &mut self.toasts, now, self.settings.reduce_motion);
        }
        let _ = help_card::show_active(ui.ctx(), &t, self.settings.reduce_motion);
        if let Some(modal) = &mut self.kernel_progress_modal {
            overlays::show_progress_modal(ui.ctx(), modal, self.settings.reduce_motion);
        }
        if let Some(mut draft) = self.readonly_probes_dialog.take() {
            let has_active = !self.readonly_probes_policy.is_empty();
            match overlays::show_readonly_probes_dialog(ui.ctx(), &mut draft, has_active) {
                overlays::ReadonlyProbesDialogResult::Open => {
                    self.readonly_probes_dialog = Some(draft);
                }
                overlays::ReadonlyProbesDialogResult::Cancel => {
                    ui.ctx().request_repaint();
                }
                overlays::ReadonlyProbesDialogResult::Save(csv) => {
                    self.dispatch_readonly_probes_config(&ctx, csv);
                    ui.ctx().request_repaint();
                }
                overlays::ReadonlyProbesDialogResult::RevokeAll => {
                    self.dispatch_readonly_probes_config(&ctx, "none".to_owned());
                    ui.ctx().request_repaint();
                }
            }
        }
        if let Some(gate) = self.pending_mixed_archive_gate.clone() {
            let t = theme::tokens_of(ui);
            let source_details =
                debian_update_core::sources::mixed_archive_source_details(&self.sources_report);
            match show_mixed_archives_dialog(ui.ctx(), &t, &gate, &source_details, &self.i18n) {
                MixedArchivesDialogResult::Open => {}
                MixedArchivesDialogResult::Cancel => {
                    self.pending_mixed_archive_gate = None;
                    ui.ctx().request_repaint();
                }
                MixedArchivesDialogResult::OpenSources => {
                    self.pending_mixed_archive_gate = None;
                    self.page = Page::Tools;
                    self.doctor_tab = DoctorTab::Sources;
                    ui.ctx().request_repaint();
                }
                MixedArchivesDialogResult::AllowOnce => {
                    self.pending_mixed_archive_gate = None;
                    self.resume_mixed_archive_action(&ctx, gate.action, false);
                    ui.ctx().request_repaint();
                }
                MixedArchivesDialogResult::AllowPermanently => {
                    self.pending_mixed_archive_gate = None;
                    self.settings.allow_mixed_archives = true;
                    self.persist_config_if_changed();
                    self.resume_mixed_archive_action(&ctx, gate.action, true);
                    ui.ctx().request_repaint();
                }
            }
        }
        if let Some(dialog) = self.active_dialog.clone() {
            let res =
                overlays::show_dialog(ui.ctx(), "app-modal", &dialog, self.settings.reduce_motion);
            match res {
                overlays::DialogResult::Open => {}
                overlays::DialogResult::SafeCancel => {
                    self.pending_confirm_reboot = false;
                    self.pending_confirm_eac_boot = false;
                    self.active_dialog = None;
                    ui.ctx().request_repaint();
                }
                overlays::DialogResult::Confirmed => {
                    let do_reboot = self.pending_confirm_reboot;
                    let do_eac_boot = self.pending_confirm_eac_boot;
                    self.pending_confirm_reboot = false;
                    self.pending_confirm_eac_boot = false;
                    self.active_dialog = None;
                    if do_eac_boot {
                        self.push_toast(
                            &ctx,
                            overlays::ToastTone::Info,
                            "Arming one-time UEFI BootNext for CachyOS EAC Linux v2...",
                        );
                        self.dispatch_action(
                            &ctx,
                            ActionRequest::Helper(HelperRequest::EacBootNext { reboot: true }),
                        );
                    } else if do_reboot {
                        self.push_toast(
                            &ctx,
                            overlays::ToastTone::Info,
                            "Requesting a clean system restart...",
                        );
                        self.dispatch_action(&ctx, ActionRequest::RebootSystem);
                    }
                    ui.ctx().request_repaint();
                }
                overlays::DialogResult::Action(action_id) => {
                    self.active_dialog = None;
                    match action_id.as_str() {
                        "heal-dpkg" | "heal-cache" => {
                            self.trigger_repair(&ctx);
                        }
                        "retry" => {
                            self.trigger_apply_plan(&ctx);
                        }
                        "refresh-plan" => {
                            self.trigger_check_now(&ctx);
                        }
                        "ask_agent" => {
                            self.active_dialog = Some(overlays::DialogKind::Confirm {
                                title: self.tr(Key::GUI_DIAG_HELP_TITLE).to_owned(),
                                body: self.tr(Key::GUI_DIAG_HELP_BODY).to_owned(),
                                confirm_label: self.tr(Key::GUI_COMMON_UNDERSTOOD).to_owned(),
                                cancel_label: self.tr(Key::GUI_COMMON_CLOSE).to_owned(),
                            });
                        }
                        _ => {}
                    }
                    ui.ctx().request_repaint();
                }
            }
        }
    }

    fn system_hub_cards(&self) -> Vec<SystemHubCard> {
        let source_errors = self
            .sources_report
            .findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Error)
            .count();
        let source_warnings = self
            .sources_report
            .findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Warning)
            .count();
        let (sources_status, sources_tone) = if source_errors > 0 {
            (
                self.i18n
                    .fmt(Key::GUI_HUB_STATUS_ERRORS, &[("count", &source_errors)]),
                Tone::Bad,
            )
        } else if source_warnings > 0 {
            (
                self.i18n
                    .fmt(Key::GUI_HUB_STATUS_WARNINGS, &[("count", &source_warnings)]),
                Tone::Warn,
            )
        } else {
            (self.tr(Key::GUI_COMMON_CLEAN).to_owned(), Tone::Ok)
        };

        let conffiles_count = self.conffiles_scan.entries.len();
        let (conffiles_status, conffiles_tone) = if conffiles_count == 0 {
            (
                self.i18n
                    .fmt(Key::GUI_HUB_STATUS_PENDING, &[("count", &0)]),
                Tone::Ok,
            )
        } else {
            (
                self.i18n
                    .fmt(Key::GUI_HUB_STATUS_PENDING, &[("count", &conffiles_count)]),
                Tone::Warn,
            )
        };

        let managed_disks = self
            .disks_model
            .partitions
            .iter()
            .filter(|p| p.is_managed)
            .count();
        let total_disks = self.disks_model.partitions.len();
        let (disks_status, disks_tone) = if managed_disks > 0 {
            (
                self.i18n
                    .fmt(Key::GUI_HUB_STATUS_MANAGED, &[("count", &managed_disks)]),
                Tone::Ok,
            )
        } else if total_disks > 0 {
            (
                self.i18n
                    .fmt(Key::GUI_HUB_STATUS_DETECTED, &[("count", &total_disks)]),
                Tone::Neutral,
            )
        } else {
            (self.tr(Key::GUI_COMMON_INSPECT).to_owned(), Tone::Neutral)
        };

        let configured_printers = self.printers_report.configured.len();
        let (printers_status, printers_tone) = if self.printers_report.stack.needs_setup() {
            (self.tr(Key::GUI_HUB_STATUS_SETUP_NEEDED).to_owned(), Tone::Warn)
        } else if configured_printers > 0 {
            (
                self.i18n.fmt(
                    Key::GUI_HUB_STATUS_CONFIGURED,
                    &[("count", &configured_printers)],
                ),
                Tone::Ok,
            )
        } else {
            (self.tr(Key::GUI_COMMON_READY).to_owned(), Tone::Neutral)
        };

        let snap_count = self.snapshots_model.snapshots.len();
        let (snapshots_status, snapshots_tone) = if self.snapshots_model.apt_hook_present {
            if snap_count > 0 {
                (
                    self.i18n
                        .fmt(Key::GUI_HUB_STATUS_SNAPSHOTS, &[("count", &snap_count)]),
                    Tone::Ok,
                )
            } else {
                (
                    self.tr(Key::GUI_HUB_STATUS_SNAPPER_ACTIVE).to_owned(),
                    Tone::Ok,
                )
            }
        } else if self.snapshots_model.snapper_configured {
            (
                self.tr(Key::GUI_HUB_STATUS_SNAPPER_READY).to_owned(),
                Tone::Info,
            )
        } else {
            let tx_count = self.snapshots_model.transactions.len();
            (
                self.i18n
                    .fmt(Key::GUI_HUB_STATUS_LOGGED, &[("count", &tx_count)]),
                Tone::Neutral,
            )
        };

        let (firmware_status, firmware_tone) = match &self.firmware_model.log_access {
            FirmwareLogAccess::PermissionDenied { .. } => (
                self.tr(Key::GUI_HUB_STATUS_LOG_ACCESS_NEEDED).to_owned(),
                Tone::Warn,
            ),
            FirmwareLogAccess::Unavailable { .. } => (
                self.tr(Key::GUI_COMMON_UNAVAILABLE).to_owned(),
                Tone::Neutral,
            ),
            FirmwareLogAccess::Readable => {
                let missing = self.firmware_model.missing.len();
                if missing == 0 {
                    (
                        self.tr(Key::GUI_HUB_STATUS_ALL_LOADED).to_owned(),
                        Tone::Ok,
                    )
                } else {
                    (
                        self.i18n
                            .fmt(Key::GUI_HUB_STATUS_MISSING, &[("count", &missing)]),
                        Tone::Warn,
                    )
                }
            }
        };

        let (firewall_status, firewall_tone) = if self.firewall_status.active {
            (self.tr(Key::GUI_COMMON_ACTIVE).to_owned(), Tone::Ok)
        } else {
            (self.tr(Key::GUI_COMMON_INACTIVE).to_owned(), Tone::Warn)
        };

        let failed_count = self.failed_services.len();
        let (services_status, services_tone) = if failed_count == 0 {
            (
                self.tr(Key::GUI_HUB_STATUS_ALL_RUNNING).to_owned(),
                Tone::Ok,
            )
        } else {
            (
                self.i18n
                    .fmt(Key::GUI_HUB_STATUS_FAILED, &[("count", &failed_count)]),
                Tone::Bad,
            )
        };

        let member_count = self
            .hardware_groups
            .iter()
            .filter(|g| g.user_is_member)
            .count();
        let present_count = self
            .hardware_groups
            .iter()
            .filter(|g| g.present_on_system)
            .count();
        let groups_status = self.i18n.fmt(
            Key::GUI_HUB_STATUS_GROUPS_ACTIVE,
            &[("member", &member_count), ("present", &present_count)],
        );

        let (multilib_status, multilib_tone) = match self.multilib_report.state {
            MultilibState::Ready => (self.tr(Key::GUI_COMMON_READY).to_owned(), Tone::Ok),
            MultilibState::ArchEnabledNeedsIndexUpdate => (
                self.tr(Key::GUI_HUB_STATUS_INDEX_NEEDED).to_owned(),
                Tone::Warn,
            ),
            MultilibState::ArchEnabledMissingLibs => {
                let missing = self.multilib_report.missing_i386.len();
                (
                    self.i18n
                        .fmt(Key::GUI_HUB_STATUS_MISSING, &[("count", &missing)]),
                    Tone::Warn,
                )
            }
            MultilibState::Disabled => (
                self.tr(Key::GUI_COMMON_DISABLED).to_owned(),
                Tone::Neutral,
            ),
        };

        let (bootloader_status, bootloader_tone) = if !self.bootloader.shadowing_menus.is_empty() {
            (
                self.tr(Key::GUI_HUB_STATUS_CHECK_MENUS).to_owned(),
                Tone::Warn,
            )
        } else if self.bootloader.limine_deployed && self.bootloader.grub_present {
            ("GRUB + Limine".to_owned(), Tone::Ok)
        } else if self.bootloader.grub_present {
            ("GRUB".to_owned(), Tone::Info)
        } else {
            (self.tr(Key::GUI_COMMON_INSPECT).to_owned(), Tone::Neutral)
        };

        let (amd_status, amd_tone) = if self.amd_graphics.report.gpus.is_empty() {
            (
                self.tr(Key::GUI_HUB_STATUS_NO_AMD_GPU).to_owned(),
                Tone::Neutral,
            )
        } else if self.amd_graphics.report.amdgpu_dkms_installed
            || !self.amd_graphics.report.foreign_amd_repos.is_empty()
            || self.amd_graphics.report.libamdhip64_5_broken
        {
            (
                self.tr(Key::GUI_COMMON_NEEDS_ATTENTION).to_owned(),
                Tone::Warn,
            )
        } else {
            (
                self.tr(Key::GUI_HUB_STATUS_MESA_ACTIVE).to_owned(),
                Tone::Ok,
            )
        };

        let disks_title = self.tr(Key::GUI_DOCTOR_TAB_DISKS).to_owned();
        let disks_sub = self.tr(Key::GUI_DOCTOR_TAB_DISKS_SUB).to_owned();
        let printers_title = self.tr(Key::GUI_DOCTOR_TAB_PRINTERS).to_owned();
        let printers_sub = self.tr(Key::GUI_DOCTOR_TAB_PRINTERS_SUB).to_owned();
        let snapshots_title = self.tr(Key::GUI_DOCTOR_TAB_SNAPSHOTS).to_owned();
        let snapshots_sub = self.tr(Key::GUI_DOCTOR_TAB_SNAPSHOTS_SUB).to_owned();
        let firmware_title = self.tr(Key::GUI_DOCTOR_TAB_FIRMWARE).to_owned();
        let firmware_sub = self.tr(Key::GUI_DOCTOR_TAB_FIRMWARE_SUB).to_owned();
        let multilib_title = self.tr(Key::GUI_DOCTOR_TAB_MULTILIB).to_owned();
        let bootloader_title = self.tr(Key::GUI_DOCTOR_TAB_BOOTLOADER).to_owned();
        let amd_title = self.tr(Key::GUI_DOCTOR_TAB_AMD).to_owned();
        let firewall_title = self.tr(Key::GUI_HUB_FIREWALL_TITLE).to_owned();
        let services_title = self.tr(Key::GUI_HUB_SERVICES_TITLE).to_owned();
        let groups_title = self.tr(Key::GUI_HUB_GROUPS_TITLE).to_owned();
        let sources_title = self.tr(Key::GUI_HUB_SOURCES_TITLE).to_owned();
        let conffiles_title = self.tr(Key::GUI_HUB_CONFFILES_TITLE).to_owned();

        vec![
            SystemHubCard {
                target: SystemHubTarget::Bootloader,
                icon: Icon::Disk,
                title: bootloader_title.clone(),
                subtitle: self.tr(Key::GUI_HUB_BOOTLOADER_SUB).to_owned(),
                status_label: bootloader_status.clone(),
                tone: bootloader_tone,
                help: HelpCardSpec {
                    title: bootloader_title,
                    plain_summary: self.tr(Key::GUI_HUB_BOOTLOADER_HELP).to_owned(),
                    badges: vec![
                        bootloader_status,
                        self.tr(Key::GUI_HUB_BOOTLOADER_BADGE).to_owned(),
                    ],
                    tech_detail: Some(self.bootloader.dual_verdict_summary.clone()),
                    related_command: Some("debian-update bootloader".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Disks,
                icon: Icon::Disk,
                title: disks_title.clone(),
                subtitle: disks_sub,
                status_label: disks_status.clone(),
                tone: disks_tone,
                help: HelpCardSpec {
                    title: disks_title,
                    plain_summary: self.tr(Key::GUI_HUB_DISKS_HELP).to_owned(),
                    badges: vec![disks_status, self.tr(Key::GUI_HUB_DISKS_BADGE).to_owned()],
                    tech_detail: Some(self.i18n.fmt(
                        Key::GUI_HUB_DISKS_TECH,
                        &[("total", &total_disks), ("managed", &managed_disks)],
                    )),
                    related_command: Some("lsblk -f".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Printers,
                icon: Icon::Printer,
                title: printers_title.clone(),
                subtitle: printers_sub,
                status_label: printers_status.clone(),
                tone: printers_tone,
                help: HelpCardSpec {
                    title: printers_title,
                    plain_summary: self.tr(Key::GUI_HUB_PRINTERS_HELP).to_owned(),
                    badges: vec![printers_status, "CUPS / IPP".to_owned()],
                    tech_detail: Some(self.i18n.fmt(
                        Key::GUI_HUB_PRINTERS_TECH,
                        &[
                            ("count", &configured_printers),
                            ("service", &self.printers_report.stack.cups_service.label()),
                        ],
                    )),
                    related_command: Some("lpstat -p -d -v -a".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Snapshots,
                icon: Icon::Layers,
                title: snapshots_title.clone(),
                subtitle: snapshots_sub,
                status_label: snapshots_status.clone(),
                tone: snapshots_tone,
                help: HelpCardSpec {
                    title: snapshots_title,
                    plain_summary: self.tr(Key::GUI_HUB_SNAPSHOTS_HELP).to_owned(),
                    badges: vec![
                        snapshots_status,
                        self.tr(Key::GUI_COMMON_READ_ONLY).to_owned(),
                    ],
                    tech_detail: Some(self.i18n.fmt(
                        Key::GUI_HUB_SNAPSHOTS_TECH,
                        &[("count", &self.snapshots_model.transactions.len())],
                    )),
                    related_command: Some("snapper -c root list".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Firmware,
                icon: Icon::Kernel,
                title: firmware_title.clone(),
                subtitle: firmware_sub,
                status_label: firmware_status.clone(),
                tone: firmware_tone,
                help: HelpCardSpec {
                    title: firmware_title,
                    plain_summary: self.tr(Key::GUI_HUB_FIRMWARE_HELP).to_owned(),
                    badges: vec![firmware_status, "non-free-firmware".to_owned()],
                    tech_detail: self
                        .firmware_model
                        .running_kernel
                        .as_ref()
                        .map(|k| self.i18n.fmt(Key::GUI_HUB_FIRMWARE_TECH, &[("kernel", k)])),
                    related_command: Some("journalctl -k -b | grep -i firmware".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Firewall,
                icon: Icon::Shield,
                title: firewall_title.clone(),
                subtitle: self.tr(Key::GUI_HUB_FIREWALL_SUB).to_owned(),
                status_label: firewall_status.clone(),
                tone: firewall_tone,
                help: HelpCardSpec {
                    title: firewall_title,
                    plain_summary: self.tr(Key::GUI_HUB_FIREWALL_HELP).to_owned(),
                    badges: vec![firewall_status],
                    tech_detail: Some(self.firewall_status.detail.clone()),
                    related_command: None,
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Services,
                icon: Icon::Settings,
                title: services_title,
                subtitle: self.tr(Key::GUI_HUB_SERVICES_SUB).to_owned(),
                status_label: services_status.clone(),
                tone: services_tone,
                help: HelpCardSpec {
                    title: self.tr(Key::GUI_HUB_SERVICES_HELP_TITLE).to_owned(),
                    plain_summary: self.tr(Key::GUI_HUB_SERVICES_HELP).to_owned(),
                    badges: vec![
                        services_status,
                        self.tr(Key::GUI_HUB_SERVICES_BADGE).to_owned(),
                    ],
                    tech_detail: Some(self.tr(Key::GUI_HUB_SERVICES_TECH).to_owned()),
                    related_command: Some("systemctl --failed".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Groups,
                icon: Icon::Lock,
                title: groups_title,
                subtitle: self.tr(Key::GUI_HUB_GROUPS_SUB).to_owned(),
                status_label: groups_status.clone(),
                tone: Tone::Info,
                help: HelpCardSpec {
                    title: self.tr(Key::GUI_HUB_GROUPS_HELP_TITLE).to_owned(),
                    plain_summary: self.tr(Key::GUI_HUB_GROUPS_HELP).to_owned(),
                    badges: vec![groups_status],
                    tech_detail: Some(self.tr(Key::GUI_HUB_GROUPS_TECH).to_owned()),
                    related_command: Some("id -Gn".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Multilib,
                icon: Icon::Layers,
                title: multilib_title.clone(),
                subtitle: self.tr(Key::GUI_HUB_MULTILIB_SUB).to_owned(),
                status_label: multilib_status.clone(),
                tone: multilib_tone,
                help: HelpCardSpec {
                    title: multilib_title,
                    plain_summary: self.tr(Key::GUI_HUB_MULTILIB_HELP).to_owned(),
                    badges: vec![multilib_status, "i386".to_owned()],
                    tech_detail: Some(self.i18n.fmt(
                        Key::GUI_HUB_MULTILIB_TECH,
                        &[
                            ("installed", &self.multilib_report.installed_i386.len()),
                            ("missing", &self.multilib_report.missing_i386.len()),
                        ],
                    )),
                    related_command: Some("dpkg --print-foreign-architectures".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Sources,
                icon: Icon::Globe,
                title: sources_title.clone(),
                subtitle: self.tr(Key::GUI_HUB_SOURCES_SUB).to_owned(),
                status_label: sources_status.clone(),
                tone: sources_tone,
                help: HelpCardSpec {
                    title: sources_title,
                    plain_summary: self.tr(Key::GUI_HUB_SOURCES_HELP).to_owned(),
                    badges: vec![sources_status, "APT".to_owned()],
                    tech_detail: Some(self.i18n.fmt(
                        Key::GUI_HUB_SOURCES_TECH,
                        &[("count", &self.sources_report.entries.len())],
                    )),
                    related_command: Some("debian-update sources".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::Conffiles,
                icon: Icon::File,
                title: conffiles_title.clone(),
                subtitle: self.tr(Key::GUI_HUB_CONFFILES_SUB).to_owned(),
                status_label: conffiles_status.clone(),
                tone: conffiles_tone,
                help: HelpCardSpec {
                    title: conffiles_title,
                    plain_summary: self.tr(Key::GUI_HUB_CONFFILES_HELP).to_owned(),
                    badges: vec![
                        conffiles_status,
                        self.tr(Key::GUI_HUB_CONFFILES_BADGE).to_owned(),
                    ],
                    tech_detail: Some(self.tr(Key::GUI_HUB_CONFFILES_TECH).to_owned()),
                    related_command: Some("debian-update conffiles".to_owned()),
                },
            },
            SystemHubCard {
                target: SystemHubTarget::AmdGraphics,
                icon: Icon::Gpu,
                title: amd_title.clone(),
                subtitle: self.tr(Key::GUI_HUB_AMD_SUB).to_owned(),
                status_label: amd_status.clone(),
                tone: amd_tone,
                help: HelpCardSpec {
                    title: amd_title,
                    plain_summary: self.tr(Key::GUI_HUB_AMD_HELP).to_owned(),
                    badges: vec![amd_status, "Mesa".to_owned()],
                    tech_detail: self
                        .amd_graphics
                        .mesa_version
                        .as_ref()
                        .map(|v| self.i18n.fmt(Key::GUI_HUB_AMD_TECH, &[("version", v)])),
                    related_command: Some("debian-update amd".to_owned()),
                },
            },
        ]
    }

    /// Pure RustGuard Health / Doctor diagnostics page (dedicated bottom sidebar item).
    fn doctor_health_page(&mut self, ui: &mut Ui) -> bool {
        let mut refresh_requested = false;
        let ctx = ui.ctx().clone();

        match pages::doctor::show_doctor_page(ui, &self.doctor_report) {
            pages::doctor::DoctorPageAction::None => {}
            pages::doctor::DoctorPageAction::AskAgent => {
                self.active_dialog = Some(overlays::DialogKind::Confirm {
                    title: self.tr(Key::GUI_DIAG_HELP_TITLE).to_owned(),
                    body: self.tr(Key::GUI_DIAG_HELP_BODY).to_owned(),
                    confirm_label: self.tr(Key::GUI_COMMON_UNDERSTOOD).to_owned(),
                    cancel_label: self.tr(Key::GUI_COMMON_CLOSE).to_owned(),
                });
                ui.ctx().request_repaint();
            }
            pages::doctor::DoctorPageAction::CopyReport => {
                let username = self
                    .live_source
                    .as_ref()
                    .map(|s| s.username.as_str())
                    .filter(|u| !u.is_empty());
                let redact = |text: &str| -> String {
                    if let Some(u) = username {
                        text.replace(u, "<user>")
                    } else {
                        text.to_owned()
                    }
                };
                let mut report = String::from("debian-update Doctor report (redacted)\n");
                for finding in &self.doctor_report.findings {
                    report.push_str(&format!(
                        "- [{:?}] {} - {}\n  {}\n",
                        finding.status,
                        finding.id,
                        redact(&finding.summary),
                        redact(&finding.detail)
                    ));
                }
                ctx.copy_text(report);
                let count = self.doctor_report.findings.len();
                let toast_msg = self
                    .i18n
                    .fmt(Key::GUI_DIAG_COPIED_TOAST, &[("count", &count)]);
                self.push_toast(&ctx, overlays::ToastTone::Info, toast_msg);
            }
            pages::doctor::DoctorPageAction::RunSuggestion { id, needs_root } => {
                if needs_root {
                    match id.as_str() {
                        "privileges.sudo_group" => {
                            let user = self
                                .live_source
                                .as_ref()
                                .map(|s| s.username.clone())
                                .or_else(|| {
                                    std::env::var("USER").ok().filter(|u| !u.trim().is_empty())
                                })
                                .unwrap_or_else(|| "user".to_owned());
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::ManageGroup {
                                    user,
                                    group: "sudo".to_owned(),
                                    add: true,
                                }),
                            );
                        }
                        "packages.dpkg" => {
                            self.trigger_repair(&ctx);
                        }
                        _ => {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("No automated root action registered for '{id}'."),
                            );
                        }
                    }
                } else {
                    self.dispatch_action(&ctx, ActionRequest::DoctorUserFix { finding_id: id });
                }
            }
            pages::doctor::DoctorPageAction::Refresh => {
                refresh_requested = true;
            }
        }
        refresh_requested
    }

    fn tools_page(&mut self, ui: &mut Ui, t: &Tokens) -> bool {
        let mut refresh_requested = false;
        let ctx = ui.ctx().clone();

        if self.doctor_tab == DoctorTab::Overview {
            let cards = self.system_hub_cards();
            let title = self.tr(Key::GUI_NAV_TOOLS).to_owned();
            let sub = self.tr(Key::GUI_NAV_TOOLS_SUB).to_owned();
            if let Some(target) = pages::doctor_hub::show_system_hub(ui, &title, &sub, &cards, t) {
                self.doctor_tab = match target {
                    SystemHubTarget::Health => DoctorTab::Health,
                    SystemHubTarget::Sources => DoctorTab::Sources,
                    SystemHubTarget::Conffiles => DoctorTab::Conffiles,
                    SystemHubTarget::Disks => DoctorTab::Disks,
                    SystemHubTarget::Printers => DoctorTab::Printers,
                    SystemHubTarget::Snapshots => DoctorTab::Snapshots,
                    SystemHubTarget::Firmware => DoctorTab::Firmware,
                    SystemHubTarget::Firewall => DoctorTab::Firewall,
                    SystemHubTarget::Services => DoctorTab::Services,
                    SystemHubTarget::Groups => DoctorTab::Groups,
                    SystemHubTarget::Multilib => DoctorTab::Multilib,
                    SystemHubTarget::Bootloader => DoctorTab::Bootloader,
                    SystemHubTarget::AmdGraphics => DoctorTab::AmdGraphics,
                };
                ui.ctx().request_repaint();
            }
            return false;
        }

        ui.add_space(space::MD);
        let back_label = self.tr(Key::GUI_TOOLS_BACK).to_owned();
        let current_title = match self.doctor_tab {
            DoctorTab::Overview => "",
            DoctorTab::Health => "Health",
            DoctorTab::Sources => "Software Sources",
            DoctorTab::Conffiles => "Configuration Files",
            DoctorTab::Disks => self.tr(Key::GUI_DOCTOR_TAB_DISKS),
            DoctorTab::Printers => self.tr(Key::GUI_DOCTOR_TAB_PRINTERS),
            DoctorTab::Snapshots => self.tr(Key::GUI_DOCTOR_TAB_SNAPSHOTS),
            DoctorTab::Firmware => self.tr(Key::GUI_DOCTOR_TAB_FIRMWARE),
            DoctorTab::Firewall => "Firewall",
            DoctorTab::Services => "Services",
            DoctorTab::Groups => "Groups",
            DoctorTab::Multilib => self.tr(Key::GUI_DOCTOR_TAB_MULTILIB),
            DoctorTab::Bootloader => self.tr(Key::GUI_DOCTOR_TAB_BOOTLOADER),
            DoctorTab::AmdGraphics => self.tr(Key::GUI_DOCTOR_TAB_AMD),
        }
        .to_owned();

        let rect = Frame::new()
            .inner_margin(Margin::symmetric(size::PAGE_PAD_X as i8, space::XS as i8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = space::MD;
                    if widgets::button(ui, &back_label, None, Kind::Ghost, Size::Small).clicked() {
                        self.doctor_tab = DoctorTab::Overview;
                        ui.ctx().request_repaint();
                    }
                    widgets::label(ui, &current_title, Txt::Label, t.text_muted);
                });
            })
            .response
            .rect;
        let full = ui.max_rect();
        ui.painter()
            .hline(full.x_range(), rect.bottom(), Stroke::new(t.line, t.border));

        match self.doctor_tab {
            DoctorTab::Overview => {}
            DoctorTab::Health => {
                if self.doctor_health_page(ui) {
                    refresh_requested = true;
                }
            }
            DoctorTab::Sources => {
                match pages::sources::show_sources_page_with_profile(
                    ui,
                    &self.sources_report,
                    self.distro_profile.as_ref(),
                ) {
                    pages::sources::SourcesPageAction::None => {}
                    pages::sources::SourcesPageAction::Refresh => {
                        refresh_requested = true;
                    }
                    pages::sources::SourcesPageAction::ModernizeSourcesRequested => {
                        if let Some(profile) = self.distro_profile.as_ref()
                            && debian_update_core::shield::evaluate_shield::<
                                debian_update_core::shield::AptModernizeSourcesWrite,
                            >(profile)
                            .is_blocked()
                        {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                "Legacy sources modernization is managed by your distribution.",
                            );
                        } else {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::ModernizeSources {
                                    assume_no: false,
                                }),
                            );
                        }
                    }
                }
            }
            DoctorTab::Conffiles => {
                match pages::conffiles::show_conffiles_page(
                    ui,
                    &self.conffiles_scan,
                    &self.conffiles_previews,
                    &mut self.conffiles_state,
                ) {
                    pages::conffiles::ConffilesPageAction::None => {}
                    pages::conffiles::ConffilesPageAction::Refresh => {
                        refresh_requested = true;
                    }
                    pages::conffiles::ConffilesPageAction::Choose {
                        artifact_path,
                        choice,
                    } => {
                        let base_path = self
                            .conffiles_scan
                            .entries
                            .iter()
                            .find(|e| e.artifact_path == artifact_path)
                            .map(|e| e.base_path.clone())
                            .unwrap_or(artifact_path);
                        match choice {
                            ConffileChoice::KeepMine | ConffileChoice::RemoveOldBackup => {
                                self.trigger_conffile_choice(base_path, true, &ctx);
                            }
                            ConffileChoice::TakeNew => {
                                self.trigger_conffile_choice(base_path, false, &ctx);
                            }
                            ConffileChoice::LeaveAlone => {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Info,
                                    format!("Left {} unchanged.", base_path.display()),
                                );
                            }
                        }
                    }
                }
            }
            DoctorTab::Disks => {
                pages::body(ui, "doctor-disks", |ui| {
                    ui.add_space(space::LG);
                    match pages::disks::show_disks_view(
                        ui,
                        &self.disks_model,
                        &mut self.disks_state,
                    ) {
                        DisksPageAction::None => {}
                        DisksPageAction::Refresh => {
                            refresh_requested = true;
                        }
                        DisksPageAction::AddMount {
                            identify_as,
                            device_id,
                            fs_type,
                            mount_point,
                            mount_options,
                            timeout_secs,
                            passno,
                        } => {
                            let wire_fs = match fs_type.trim().to_ascii_lowercase().as_str() {
                                "ntfs" | "ntfs3" | "ntfs-3g" => "ntfs3".to_owned(),
                                "fat32" | "fat" | "vfat" => "vfat".to_owned(),
                                other => other.to_owned(),
                            };
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("Saving boot-safe mount for {mount_point}..."),
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::DiskMountAdd {
                                    uuid: device_id,
                                    fs_type: wire_fs,
                                    mount_point: PathBuf::from(mount_point),
                                    preset: "auto".to_owned(),
                                    timeout_secs: timeout_secs.clamp(5, 15),
                                    identify_as: identify_as.as_str().to_owned(),
                                    mount_options: Some(mount_options),
                                    passno,
                                }),
                            );
                            self.disks_state.reset();
                        }
                        DisksPageAction::RemoveMount {
                            identify_as,
                            device_id,
                            mount_point,
                        } => {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("Removing managed mount at {mount_point}..."),
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::DiskMountRemove {
                                    uuid: device_id,
                                    mount_point: PathBuf::from(mount_point),
                                    identify_as: identify_as.as_str().to_owned(),
                                }),
                            );
                        }
                        DisksPageAction::Unmount { mount_point } => {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("Unmounting {mount_point}..."),
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::DiskMountUnmount {
                                    mount_point: PathBuf::from(mount_point),
                                }),
                            );
                        }
                    }
                });
            }
            DoctorTab::Printers => {
                if self.live_source.is_some()
                    && !self.printers_state.telemetry_loaded
                    && !self.printers_state.telemetry_loading
                    && !self.printers_report.configured.is_empty()
                {
                    self.printers_state.telemetry_loading = true;
                    self.dispatch_action(
                        &ctx,
                        ActionRequest::ProbePrintersTelemetry(
                            self.printers_report.configured.clone(),
                        ),
                    );
                }
                pages::body(ui, "tools-printers", |ui| {
                    ui.add_space(space::LG);
                    match pages::printers::show_printers_view(
                        ui,
                        &self.printers_report,
                        &mut self.printers_state,
                    ) {
                        PrintersPageAction::None => {}
                        PrintersPageAction::Refresh => {
                            refresh_requested = true;
                            if self.live_source.is_some()
                                && !self.printers_report.configured.is_empty()
                            {
                                self.printers_state.telemetry_loading = true;
                                self.dispatch_action(
                                    &ctx,
                                    ActionRequest::ProbePrintersTelemetry(
                                        self.printers_report.configured.clone(),
                                    ),
                                );
                            }
                        }
                        PrintersPageAction::Scan => {
                            self.printers_state.scanning = true;
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                "Scanning local USB and Avahi/IPP network printers...",
                            );
                            self.dispatch_action(&ctx, ActionRequest::ScanPrinters);
                        }
                        PrintersPageAction::SetupCupsStack => {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                "Setting up CUPS, Avahi, and driverless printing services...",
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::PrinterSetup),
                            );
                        }
                        PrintersPageAction::SetupScannerStack => {
                            let missing: Vec<String> = self
                                .printers_report
                                .scanner_stack
                                .missing_packages()
                                .into_iter()
                                .map(str::to_owned)
                                .collect();
                            if !missing.is_empty() {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Info,
                                    format!(
                                        "Installing Debian scanning packages ({})...",
                                        missing.join(", ")
                                    ),
                                );
                                self.dispatch_action(
                                    &ctx,
                                    ActionRequest::Helper(HelperRequest::Install {
                                        packages: missing,
                                        allow_mixed_archives: self.settings.allow_mixed_archives,
                                    }),
                                );
                            }
                        }
                        PrintersPageAction::AddPrinter {
                            name,
                            uri,
                            description,
                            location,
                        } => {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("Adding driverless printer queue '{name}'..."),
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::PrinterAdd {
                                    name,
                                    uri,
                                    description,
                                    location,
                                }),
                            );
                            self.printers_state.reset_manual_form();
                        }
                        PrintersPageAction::ManagePrinter { name, action } => {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("{} ({name})...", action.description()),
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::PrinterManage {
                                    name,
                                    action: action.as_str().to_owned(),
                                }),
                            );
                        }
                        PrintersPageAction::OpenWebPanel(url) => {
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("Opening printer web panel ({url})..."),
                            );
                            self.dispatch_action(&ctx, ActionRequest::OpenPrinterWebPanel(url));
                        }
                        PrintersPageAction::RunMaintenance {
                            printer_name,
                            printer_key,
                            lan_ipv4,
                            kind,
                        } => {
                            self.printers_state.maint_running = true;
                            self.printers_state.maint_status_error = false;
                            self.printers_state.maint_progress_pct = 10;
                            self.printers_state.maint_status_text =
                                Some(format!("Starting {} on {printer_name}...", kind.label()));
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                format!("{} ({printer_name})...", kind.label()),
                            );
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::RunPrinterMaintenance {
                                    printer_name,
                                    printer_key,
                                    lan_ipv4,
                                    kind,
                                },
                            );
                        }
                        PrintersPageAction::DiscoverScanners => {
                            self.printers_state.scanner_discovering = true;
                            self.printers_state.scan_error = None;
                            self.push_toast(
                                &ctx,
                                overlays::ToastTone::Info,
                                "Searching for SANE / AirScan scanners...",
                            );
                            self.dispatch_action(&ctx, ActionRequest::DiscoverScanners);
                        }
                        PrintersPageAction::ScanDocumentPage {
                            device_id,
                            caps,
                            mode,
                            dpi,
                            source,
                        } => {
                            self.printers_state.scan_in_progress = true;
                            self.printers_state.scan_error = None;
                            self.printers_state.scan_status = Some(format!(
                                "Scanning page ({}, {} DPI, {})...",
                                mode.label(),
                                dpi,
                                source.label()
                            ));
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::ScanDocumentPage {
                                    device_id,
                                    caps,
                                    mode,
                                    dpi,
                                    source,
                                },
                            );
                        }
                        PrintersPageAction::SaveScannedDocument { format, dest_path } => {
                            self.printers_state.scan_saving = true;
                            self.printers_state.scan_error = None;
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::SaveScannedDocument {
                                    pages: self.printers_state.scanned_pages.clone(),
                                    format,
                                    dest_path,
                                },
                            );
                        }
                    }
                });
            }
            DoctorTab::Snapshots => {
                pages::body(ui, "doctor-snapshots", |ui| {
                    ui.add_space(space::LG);
                    match pages::snapshots::show_snapshots_view(ui, &self.snapshots_model) {
                        SnapshotsPageAction::None => {}
                        SnapshotsPageAction::Refresh => {
                            refresh_requested = true;
                        }
                    }
                });
            }
            DoctorTab::Firmware => {
                pages::body(ui, "doctor-firmware", |ui| {
                    ui.add_space(space::LG);
                    let is_ubuntu_family = self
                        .distro_profile
                        .as_ref()
                        .is_some_and(|p| p.kind.is_ubuntu_family() || p.base.is_ubuntu_base());
                    match pages::firmware::show_firmware_view_for_distro(
                        ui,
                        &self.firmware_model,
                        is_ubuntu_family,
                    ) {
                        FirmwarePageAction::None => {}
                        FirmwarePageAction::Refresh => {
                            refresh_requested = true;
                        }
                        FirmwarePageAction::InstallPackages(packages) => {
                            if !packages.is_empty() {
                                self.push_toast(
                                    &ctx,
                                    overlays::ToastTone::Info,
                                    format!(
                                        "Installing firmware package(s): {}...",
                                        packages.join(", ")
                                    ),
                                );
                                self.dispatch_apt_helper_action(
                                    &ctx,
                                    HelperRequest::Install {
                                        packages,
                                        allow_mixed_archives: self.settings.allow_mixed_archives,
                                    },
                                );
                            }
                        }
                    }
                });
            }
            DoctorTab::Firewall => {
                pages::body(ui, "doctor-firewall", |ui| {
                    ui.add_space(space::LG);
                    match pages::sysadmin::show_firewall_view_for_distro(
                        ui,
                        &self.firewall_status,
                        self.firewall_profile,
                        self.distro_profile.as_ref(),
                    ) {
                        pages::sysadmin::SysadminPageAction::PreviewFirewall(profile) => {
                            self.firewall_profile = profile;
                            ui.ctx().request_repaint();
                        }
                        pages::sysadmin::SysadminPageAction::ApplyFirewall(profile) => {
                            let profile_name = match profile {
                                FirewallProfile::Home => "home",
                                FirewallProfile::Public => "public",
                            };
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::ApplyFirewall {
                                    profile: profile_name.to_owned(),
                                }),
                            );
                        }
                        pages::sysadmin::SysadminPageAction::Refresh => {
                            refresh_requested = true;
                        }
                        pages::sysadmin::SysadminPageAction::None
                        | pages::sysadmin::SysadminPageAction::InspectService(_)
                        | pages::sysadmin::SysadminPageAction::ManageGroup { .. }
                        | pages::sysadmin::SysadminPageAction::ToggleMultilibGamingExtras(_)
                        | pages::sysadmin::SysadminPageAction::EnableMultilibI386
                        | pages::sysadmin::SysadminPageAction::InstallMultilibStack { .. } => {}
                    }
                });
            }
            DoctorTab::Services => {
                pages::body(ui, "doctor-services", |ui| {
                    ui.add_space(space::LG);
                    match pages::sysadmin::show_services_view_for_distro(
                        ui,
                        &self.failed_services,
                        self.distro_profile.as_ref(),
                    ) {
                        pages::sysadmin::SysadminPageAction::Refresh => {
                            refresh_requested = true;
                        }
                        pages::sysadmin::SysadminPageAction::InspectService(unit) => {
                            self.dispatch_action(&ctx, ActionRequest::InspectServiceUnit { unit });
                        }
                        pages::sysadmin::SysadminPageAction::None
                        | pages::sysadmin::SysadminPageAction::PreviewFirewall(_)
                        | pages::sysadmin::SysadminPageAction::ApplyFirewall(_)
                        | pages::sysadmin::SysadminPageAction::ManageGroup { .. }
                        | pages::sysadmin::SysadminPageAction::ToggleMultilibGamingExtras(_)
                        | pages::sysadmin::SysadminPageAction::EnableMultilibI386
                        | pages::sysadmin::SysadminPageAction::InstallMultilibStack { .. } => {}
                    }
                });
            }
            DoctorTab::Groups => {
                pages::body(ui, "doctor-groups", |ui| {
                    ui.add_space(space::LG);
                    let user = self
                        .live_source
                        .as_ref()
                        .map(|s| s.username.as_str())
                        .unwrap_or("user");
                    match pages::sysadmin::show_groups_view(ui, user, &self.hardware_groups) {
                        pages::sysadmin::SysadminPageAction::Refresh => {
                            refresh_requested = true;
                        }
                        pages::sysadmin::SysadminPageAction::ManageGroup { user, group, add } => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::ManageGroup {
                                    user,
                                    group,
                                    add,
                                }),
                            );
                        }
                        pages::sysadmin::SysadminPageAction::None
                        | pages::sysadmin::SysadminPageAction::PreviewFirewall(_)
                        | pages::sysadmin::SysadminPageAction::ApplyFirewall(_)
                        | pages::sysadmin::SysadminPageAction::InspectService(_)
                        | pages::sysadmin::SysadminPageAction::ToggleMultilibGamingExtras(_)
                        | pages::sysadmin::SysadminPageAction::EnableMultilibI386
                        | pages::sysadmin::SysadminPageAction::InstallMultilibStack { .. } => {}
                    }
                });
            }
            DoctorTab::Multilib => {
                pages::body(ui, "doctor-multilib", |ui| {
                    ui.add_space(space::LG);
                    let is_ubuntu_family = self
                        .distro_profile
                        .as_ref()
                        .is_some_and(|p| p.kind.is_ubuntu_family() || p.base.is_ubuntu_base());
                    match pages::sysadmin::show_multilib_view_for_distro(
                        ui,
                        &self.multilib_report,
                        self.multilib_include_gaming_extras,
                        is_ubuntu_family,
                    ) {
                        pages::sysadmin::SysadminPageAction::Refresh => {
                            refresh_requested = true;
                        }
                        pages::sysadmin::SysadminPageAction::ToggleMultilibGamingExtras(
                            enabled,
                        ) => {
                            self.multilib_include_gaming_extras = enabled;
                            self.recompute_multilib_recommendations();
                            ui.ctx().request_repaint();
                        }
                        pages::sysadmin::SysadminPageAction::EnableMultilibI386 => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::SetupMultilib {
                                    enable_i386: true,
                                    packages: Vec::new(),
                                }),
                            );
                        }
                        pages::sysadmin::SysadminPageAction::InstallMultilibStack {
                            enable_i386,
                            packages,
                        } => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::SetupMultilib {
                                    enable_i386,
                                    packages,
                                }),
                            );
                        }
                        pages::sysadmin::SysadminPageAction::None
                        | pages::sysadmin::SysadminPageAction::PreviewFirewall(_)
                        | pages::sysadmin::SysadminPageAction::ApplyFirewall(_)
                        | pages::sysadmin::SysadminPageAction::InspectService(_)
                        | pages::sysadmin::SysadminPageAction::ManageGroup { .. } => {}
                    }
                });
            }
            DoctorTab::Bootloader => {
                pages::body(ui, "doctor-bootloader", |ui| {
                    ui.add_space(space::LG);
                    let signer_mode = match self.bootloader.signer_mode {
                        SignerMode::ShimMok => "shim-mok",
                        SignerMode::Sbctl => "sbctl",
                        SignerMode::Unsigned => "unsigned",
                    }
                    .to_owned();
                    let depth = self.bootloader.snapper_depth.clamp(1, 10);
                    match pages::bootloader::show_bootloader_view_all_tabs_with_profile(
                        ui,
                        &self.bootloader,
                        &mut self.grub_cmdline_editor,
                        &mut self.limine_wizard,
                        &mut self.limine_customizer,
                        &mut self.sdboot_wizard,
                        &mut self.sdboot_customizer,
                        &mut self.refind_wizard,
                        &mut self.refind_customizer,
                        &self.i18n,
                        self.distro_profile.as_ref(),
                    ) {
                        pages::bootloader::BootloaderViewAction::None => {}
                        pages::bootloader::BootloaderViewAction::Refresh => {
                            refresh_requested = true;
                        }
                        pages::bootloader::BootloaderViewAction::ConfigureReadonlyProbes => {
                            self.open_readonly_probes_dialog();
                        }
                        pages::bootloader::BootloaderViewAction::InstallLimineBinary => {
                            self.start_install_queue(
                                &ctx,
                                vec![(
                                    format!("Limine {}", actions::LIMINE_PINNED_VERSION),
                                    ActionRequest::InstallLimineBinary,
                                )],
                            );
                        }
                        pages::bootloader::BootloaderViewAction::DeployLimineTestOnce => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::LimineDeploy {
                                    test_once: true,
                                    signer_mode,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::DeployLiminePermanent => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::LimineDeploy {
                                    test_once: false,
                                    signer_mode,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::SyncLimine => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::LimineCommit {
                                    kernel_version: None,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::RollbackToGrub => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::LimineRollbackGrub {
                                    purge_limine_dir: false,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::SyncSnapper => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::LimineSnapperSync { depth }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::SetupSbctl => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::LimineSbctlSetup {
                                    include_microsoft: true,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::CheckLimineBlake2b => {
                            self.dispatch_action(&ctx, ActionRequest::CheckLimineBlake2b);
                        }
                        pages::bootloader::BootloaderViewAction::ApplyLimineZone1 {
                            config,
                            local_wallpaper_path,
                        } => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::ApplyLimineConfig {
                                    config,
                                    local_wallpaper_path,
                                },
                            );
                        }
                        pages::bootloader::BootloaderViewAction::SaveGrubCmdline(cmdline) => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::GrubUpdateCmdline { cmdline }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::EacBootNextReboot => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::EacBootNext { reboot: true }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::SyncGrubEacBootnext => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::Repair),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::EacRollback => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::EacRollback {
                                    restore_grub_shim: false,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::DeploySdbootTestOnce {
                            profile,
                        } => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::SdbootDeploy {
                                    profile: profile.as_str().to_owned(),
                                    test_once: true,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::DeploySdbootPermanent {
                            profile,
                        } => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::SdbootDeploy {
                                    profile: profile.as_str().to_owned(),
                                    test_once: false,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::ApplySdbootConfig { config } => {
                            self.dispatch_action(&ctx, ActionRequest::ApplySdbootConfig { config });
                        }
                        pages::bootloader::BootloaderViewAction::SyncSdbootSnapper { depth } => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::SdbootSyncSnapper { depth }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::CheckSdboot => {
                            self.dispatch_action(&ctx, ActionRequest::CheckSdboot);
                        }
                        pages::bootloader::BootloaderViewAction::InstallDracutOptional => {
                            self.dispatch_apt_helper_action(
                                &ctx,
                                HelperRequest::Install {
                                    packages: vec!["dracut".to_owned()],
                                    allow_mixed_archives: self.settings.allow_mixed_archives,
                                },
                            );
                        }
                        pages::bootloader::BootloaderViewAction::RollbackSdbootToGrub => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::SdbootRollbackGrub),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::DeployRefindTestOnce => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::RefindDeploy {
                                    test_once: true,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::DeployRefindPermanent => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::RefindDeploy {
                                    test_once: false,
                                }),
                            );
                        }
                        pages::bootloader::BootloaderViewAction::ApplyRefindConfig { config } => {
                            self.dispatch_action(&ctx, ActionRequest::ApplyRefindConfig { config });
                        }
                        pages::bootloader::BootloaderViewAction::CheckRefind => {
                            self.dispatch_action(&ctx, ActionRequest::CheckRefind);
                        }
                        pages::bootloader::BootloaderViewAction::RollbackRefindToGrub => {
                            self.dispatch_action(
                                &ctx,
                                ActionRequest::Helper(HelperRequest::RefindRollbackGrub),
                            );
                        }
                    }
                });
            }
            DoctorTab::AmdGraphics => {
                pages::body(ui, "doctor-amd-graphics", |ui| {
                    ui.add_space(space::LG);
                    let is_ubuntu_family = self
                        .distro_profile
                        .as_ref()
                        .is_some_and(|p| p.kind.is_ubuntu_family() || p.base.is_ubuntu_base());
                    match pages::amd::show_amd_graphics_view_for_distro(
                        ui,
                        &self.amd_graphics,
                        is_ubuntu_family,
                    ) {
                        pages::amd::AmdViewAction::None => {}
                        pages::amd::AmdViewAction::Refresh => {
                            refresh_requested = true;
                        }
                    }
                });
            }
        }
        refresh_requested
    }

    fn go(&mut self, ui: &Ui, page: Page) {
        if self.page != page {
            self.page = page;
            if page == Page::Tools {
                self.doctor_tab = DoctorTab::Overview;
            }
            ui.ctx().request_repaint();
        } else if page == Page::Tools && self.doctor_tab != DoctorTab::Overview {
            self.doctor_tab = DoctorTab::Overview;
            ui.ctx().request_repaint();
        }
    }

    fn brand(&mut self, ui: &mut Ui, t: &Tokens) {
        let (rect, _) = ui.allocate_exact_size(
            vec2(ui.available_width(), size::APP_ICON + 16.0),
            Sense::hover(),
        );
        let icon_box = Rect::from_min_size(
            pos2(rect.left() + 8.0, rect.top() + 2.0),
            vec2(size::APP_ICON, size::APP_ICON),
        );
        // the Debian logo, centred in its square box
        let logo_w = self.logo.size_at(size::APP_ICON).x;
        let logo_rect = Rect::from_min_size(
            pos2(icon_box.center().x - logo_w / 2.0, icon_box.top()),
            vec2(logo_w, size::APP_ICON),
        );
        let checking = self.live_loading;
        let has_updates = self.model.ready() > 0 || !self.unified_extras.is_empty();
        if checking {
            let phase = if self.settings.reduce_motion {
                0.5
            } else {
                let now = ui.input(|i| i.time);
                ui.ctx().request_repaint_after(Duration::from_millis(33));
                (0.5 - 0.5 * (std::f64::consts::TAU * now / 3.5).cos()) as f32
            };
            self.logo
                .paint(ui, logo_rect, t.icon_mask.gamma_multiply(1.0 - phase));
            self.logo_checking
                .paint(ui, logo_rect, t.icon_mask.gamma_multiply(phase));
        } else {
            self.logo.paint(ui, logo_rect, t.icon_mask);
            if has_updates {
                badge_pending(ui, icon_box, t);
            } else {
                badge(ui, icon_box, t);
            }
        }
        // the wordmark and the line under it
        let x = icon_box.right() + 10.0;
        let avail_w = (rect.right() - x).max(1.0);
        let slot_h = size::WORDMARK_H;
        let natural_w = self.wordmark.size_at(slot_h, t.dark()).x;
        let wm_h = if natural_w > avail_w && natural_w > 0.0 {
            slot_h * (avail_w / natural_w)
        } else {
            slot_h
        };
        let top = icon_box.center().y - (slot_h + 3.0 + 14.0) / 2.0;
        let wm_top = top + (slot_h - wm_h) / 2.0;
        self.wordmark.current(t.dark()).paint(
            ui,
            Rect::from_min_size(pos2(x, wm_top), vec2(avail_w, wm_h)),
            t.icon_mask,
        );
        let sub = self
            .model
            .facts
            .brand_release
            .as_deref()
            .or_else(|| {
                (!self.distro_kind.is_pure_debian()).then_some(self.distro_kind.display_name())
            })
            .unwrap_or_else(|| self.tr(Key::GUI_BRAND_SUB));
        let g = ui.painter().layout_no_wrap(
            sub.to_owned(),
            widgets::font(ui, Txt::Small),
            t.text_muted,
        );
        ui.painter()
            .galley(pos2(x, top + slot_h + 3.0), g, t.text_muted);
        // the window's name to a screen reader (the wordmark is a picture)
        let name = if self.distro_kind.is_pure_debian() {
            self.tr(Key::GUI_APP_NAME).to_owned()
        } else {
            crisp::distro_wordmark_name(self.distro_kind).to_owned()
        };
        ui.interact(rect, Id::unique("brand"), Sense::hover())
            .widget_info(move || egui::WidgetInfo::labeled(egui::Role::Image, true, name.clone()));
    }

    /// Maps a single curated APT card install action into a `(label, ActionRequest)` pair.
    fn curated_apt_action_to_queue_item(
        &self,
        id: &'static str,
        packages: Vec<String>,
    ) -> Option<(String, ActionRequest)> {
        let cpu_level = self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
        match id {
            "lact" => Some((
                "LACT GPU Control".to_owned(),
                ActionRequest::InstallCuratedLact,
            )),
            "scx" => Some((
                "SCX Schedulers".to_owned(),
                ActionRequest::InstallCuratedScx { cpu_level },
            )),
            "ananicy-cpp" => Some((
                "Ananicy-Cpp".to_owned(),
                ActionRequest::InstallCuratedAnanicy { cpu_level },
            )),
            "hyprland-barebones" => {
                let installed_dpkg = self.installed_dpkg_packages();
                let mut barebones: Vec<String> =
                    core_curated::hyprland_barebones_install_packages(&installed_dpkg)
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                if barebones.is_empty() {
                    barebones = core_curated::HYPRLAND_BAREBONES_PACKAGES
                        .iter()
                        .map(|pkg| (*pkg).to_owned())
                        .collect();
                }
                Some((
                    "Hyprland (barebones)".to_owned(),
                    ActionRequest::InstallHyprlandBarebones {
                        packages: barebones,
                    },
                ))
            }
            _ if !packages.is_empty() => Some((
                packages.join(", "),
                ActionRequest::Helper(HelperRequest::Install {
                    packages,
                    allow_mixed_archives: self.settings.allow_mixed_archives,
                }),
            )),
            _ => None,
        }
    }

    /// Combines plain APT curated installs into one single Polkit transaction and queues specialized
    /// curated and Flatpak installs sequentially behind it.
    fn build_curated_batch_queue(
        &self,
        actions: Vec<pages::curated::CuratedPageAction>,
    ) -> Vec<(String, ActionRequest)> {
        let cpu_level = self.kernels_model.cpu_level.unwrap_or(CpuLevel::Baseline);
        let mut plain_apt: Vec<String> = Vec::new();
        let mut specialized: Vec<(String, ActionRequest)> = Vec::new();

        for act in actions {
            match act {
                pages::curated::CuratedPageAction::InstallEpicGamesLauncher => {
                    specialized.push((
                        "Epic Games Launcher".to_owned(),
                        ActionRequest::InstallEpicGamesLauncher,
                    ));
                }
                pages::curated::CuratedPageAction::InstallCachyosMangohud => {
                    let is_sid = self.distro_profile.as_ref().is_none_or(|p| {
                        p.kind == DistroKind::Debian
                            && p.base == debian_update_core::distro::DebianBase::Sid
                            && !p.track.is_franken_mixed()
                    });
                    let label = if is_sid {
                        "MangoHud (CachyOS)"
                    } else {
                        "MangoHud"
                    };
                    specialized.push((
                        label.to_owned(),
                        ActionRequest::InstallCachyosMangohud { cpu_level },
                    ));
                }
                pages::curated::CuratedPageAction::InstallCachyosApp(app) => {
                    specialized.push((
                        app.display_name().to_owned(),
                        ActionRequest::InstallCachyosCuratedApp { app, cpu_level },
                    ));
                }
                pages::curated::CuratedPageAction::InstallFlatpak { app_id, .. } => {
                    specialized.push((app_id.clone(), ActionRequest::FlatpakInstall { app_id }));
                }
                pages::curated::CuratedPageAction::InstallCuratedAppImage { id } => {
                    if let Some(home) = self.active_home_dir() {
                        specialized.push((
                            id.to_owned(),
                            ActionRequest::InstallCuratedAppImage {
                                home,
                                id: id.to_owned(),
                            },
                        ));
                    }
                }
                pages::curated::CuratedPageAction::InstallApt { id, packages } => {
                    if matches!(id, "lact" | "scx" | "ananicy-cpp" | "hyprland-barebones") {
                        if let Some(item) = self.curated_apt_action_to_queue_item(id, packages) {
                            specialized.push(item);
                        }
                    } else {
                        for pkg in packages {
                            if !plain_apt.contains(&pkg) {
                                plain_apt.push(pkg);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let mut items = Vec::new();
        if !plain_apt.is_empty() {
            let label = if plain_apt.len() == 1 {
                plain_apt[0].clone()
            } else {
                format!("{} curated packages", plain_apt.len())
            };
            items.push((
                label,
                ActionRequest::Helper(HelperRequest::Install {
                    packages: plain_apt,
                    allow_mixed_archives: self.settings.allow_mixed_archives,
                }),
            ));
        }
        items.extend(specialized);
        items
    }

    /// Starts a single or multi-app installation with a centered Norse Calm Glass percentage
    /// progress modal popup.
    fn start_install_queue(
        &mut self,
        ctx: &egui::Context,
        mut items: Vec<(String, ActionRequest)>,
    ) {
        if items.is_empty() {
            return;
        }
        let has_apt_mutation = items.iter().any(|(_, req)| {
            matches!(
                req,
                ActionRequest::Helper(HelperRequest::Install { .. } | HelperRequest::Remove { .. })
            )
        });
        if has_apt_mutation && let Some((warn_code, reason)) = self.apt_mixed_archives_warn_gate() {
            if !self.settings.allow_mixed_archives {
                self.pending_mixed_archive_gate = Some(PendingMixedArchiveGate {
                    warn_code,
                    reason,
                    action: PendingMixedArchiveAction::InstallQueue(items),
                });
                ctx.request_repaint();
                return;
            }
            for (_, req) in &mut items {
                if let ActionRequest::Helper(h) = req {
                    Self::apply_allow_mixed_to_helper_request(h, true);
                }
            }
        }
        self.start_install_queue_unchecked(ctx, items);
    }

    fn start_install_queue_unchecked(
        &mut self,
        ctx: &egui::Context,
        items: Vec<(String, ActionRequest)>,
    ) {
        if items.is_empty() {
            return;
        }
        self.pending_install_queue = items.into();
        self.batch_install_total = self.pending_install_queue.len();
        self.batch_install_done = 0;
        let _ = self.dispatch_next_queued_install(ctx);
    }

    fn dispatch_next_queued_install(&mut self, ctx: &egui::Context) -> bool {
        let Some((label, req)) = self.pending_install_queue.pop_front() else {
            return false;
        };
        let total = self.batch_install_total.max(1);
        let current = self.batch_install_done + 1;
        let slice_lo = ((self.batch_install_done * 100) / total).clamp(6, 92) as u8;
        let slice_hi = ((current * 100) / total)
            .saturating_sub(3)
            .clamp(usize::from(slice_lo) + 4, 98) as u8;
        self.modal_progress_range = (slice_lo, slice_hi);

        let title = if total == 1 {
            format!("Installing {label}")
        } else {
            format!("Installing {total} apps ({current} of {total})")
        };
        let step = format!("Installing {label}...");
        if let Some(modal) = &mut self.kernel_progress_modal {
            modal.set_milestone(title, step, slice_lo, slice_hi);
        } else {
            self.kernel_progress_modal = Some(overlays::KernelProgressModal::new(
                title, step, slice_lo, slice_hi,
            ));
        }
        self.dispatch_action(ctx, req);
        ctx.request_repaint();
        true
    }

    /// Advances a multi-app batch queue on success, or clears it cleanly on completion/failure.
    /// Returns `true` when another queued item was dispatched and the modal should remain open.
    fn advance_install_queue(&mut self, ctx: &egui::Context, succeeded: bool) -> bool {
        if self.batch_install_total == 0 {
            return false;
        }
        if !succeeded {
            self.pending_install_queue.clear();
            self.batch_install_total = 0;
            self.batch_install_done = 0;
            return false;
        }
        self.batch_install_done += 1;
        if self.dispatch_next_queued_install(ctx) {
            return true;
        }
        if self.batch_install_total > 1 {
            self.push_toast(
                ctx,
                overlays::ToastTone::Success,
                format!("Installed {} apps.", self.batch_install_total),
            );
        }
        self.batch_install_total = 0;
        self.batch_install_done = 0;
        false
    }

    /// Returns `Some` only when Easy Anti-Cheat Linux v2 is installed and staged on this host.
    /// Non-EAC systems return `None` so zero extra EAC controls are shown anywhere in the window.
    #[must_use]
    pub fn eac_quick_action_state(&self) -> Option<EacQuickActionState> {
        let eac = self.bootloader.eac.as_ref()?;
        if !eac.eac_boot_entry_staged {
            return None;
        }
        let kernel = eac.eac_kernel_installed.as_ref()?.clone();
        let running_eac = self
            .model
            .facts
            .kernel
            .as_deref()
            .is_some_and(|k| k.to_ascii_lowercase().contains("cachyos-eac"));
        Some(EacQuickActionState {
            kernel,
            running_eac,
        })
    }

    /// Opens the 1-step confirmation dialog to set one-time UEFI `BootNext` and reboot directly
    /// into EAC Gaming Mode (even when already running the EAC kernel, avoiding a double reboot).
    pub fn request_eac_boot_next_confirm(&mut self, ctx: &egui::Context) {
        let Some(state) = self.eac_quick_action_state() else {
            return;
        };
        self.pending_confirm_reboot = false;
        self.pending_confirm_eac_boot = true;
        let body = self.i18n.fmt(
            Key::GUI_EAC_QUICK_CONFIRM_BODY,
            &[("kernel", &state.kernel)],
        );
        self.active_dialog = Some(overlays::DialogKind::Confirm {
            title: self.tr(Key::GUI_EAC_QUICK_CONFIRM_TITLE).to_owned(),
            body,
            confirm_label: self.tr(Key::GUI_EAC_QUICK_REBOOT_BTN).to_owned(),
            cancel_label: self.tr(Key::GUI_EAC_QUICK_CANCEL_BTN).to_owned(),
        });
        ctx.request_repaint();
    }

    /// Opens the 1-step confirmation dialog for a normal restart back to the default bootloader.
    pub fn request_normal_reboot_confirm(&mut self, ctx: &egui::Context) {
        if self.eac_quick_action_state().is_none() {
            return;
        }
        self.pending_confirm_eac_boot = false;
        self.pending_confirm_reboot = true;
        self.active_dialog = Some(overlays::DialogKind::Confirm {
            title: self.tr(Key::GUI_EAC_QUICK_CONFIRM_RETURN_TITLE).to_owned(),
            body: self.tr(Key::GUI_EAC_QUICK_CONFIRM_RETURN_BODY).to_owned(),
            confirm_label: self.tr(Key::GUI_EAC_QUICK_RETURN_BTN).to_owned(),
            cancel_label: self.tr(Key::GUI_EAC_QUICK_CANCEL_BTN).to_owned(),
        });
        ctx.request_repaint();
    }

    /// Navigates directly to the Easy Anti-Cheat sub-tab on the Kernels page.
    pub fn open_eac_details(&mut self, ui: &mut Ui) {
        self.kernels_cachyos_state.active_tab = pages::kernels::KernelsTab::Eac;
        self.go(ui, Page::Kernels);
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        let t = theme::tokens_of(ui);
        ui.spacing_mut().item_spacing.y = space::XS;
        let mark_left = ui.max_rect().left() - 10.0;
        self.brand(ui, &t);
        let updates = self.model.ready() + self.unified_extras.count();
        let entry = |app: &mut App, ui: &mut Ui, page: Page| {
            let count = (page == Page::Updates && updates > 0).then_some(updates);
            let r = widgets::nav_item(
                ui,
                page.icon(),
                app.tr(page.key()),
                app.page == page,
                count,
                mark_left,
            );
            if r.clicked() {
                app.go(ui, page);
            }
        };
        for p in Page::MAIN {
            entry(self, ui, p);
        }
        if self.settings.show_power_tools {
            widgets::nav_caption(ui, self.tr(Key::GUI_NAV_POWER_TOOLS));
            for p in Page::POWER {
                entry(self, ui, p);
            }
        }
        // Doctor, Settings and the RustGuard line sit at the bottom (a panel inside the panel, so
        // they take exactly the room they need)
        let eac_quick = self.eac_quick_action_state();
        let mut trigger_eac_quick = false;
        Panel::bottom("sections-bottom")
            .resizable(false)
            .show_separator_line(false)
            .frame(Frame::NONE)
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = space::XS;
                if let Some(eac_state) = &eac_quick {
                    let pill_title = self.tr(if eac_state.running_eac {
                        Key::GUI_EAC_QUICK_SIDEBAR_ACTIVE
                    } else {
                        Key::GUI_EAC_QUICK_SIDEBAR_READY
                    });
                    let pill_sub = if eac_state.running_eac {
                        eac_state.kernel.as_str()
                    } else {
                        self.tr(Key::GUI_EAC_QUICK_SIDEBAR_READY_SUB)
                    };
                    let btn_label = self.tr(Key::GUI_EAC_QUICK_SIDEBAR_BOOT_BTN);
                    Frame::new()
                        .fill(t.surface)
                        .stroke(Stroke::new(t.line, t.border))
                        .corner_radius(theme::paint::corner(t.r(theme::radius::LG)))
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = space::XS;
                                // Row 1: status dot + short title on the left, compact Boot button on the right.
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = space::SM;
                                    let (dot_rect, _) =
                                        ui.allocate_exact_size(vec2(7.0, 7.0), Sense::hover());
                                    let dot_color = if eac_state.running_eac {
                                        t.success
                                    } else {
                                        t.accent
                                    };
                                    ui.painter()
                                        .circle_filled(dot_rect.center(), 3.5, dot_color);
                                    widgets::label_line(ui, pill_title, Txt::Small, t.text);
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if widgets::button(
                                                ui,
                                                btn_label,
                                                Some(Icon::Restart),
                                                Kind::Normal,
                                                Size::Small,
                                            )
                                            .clicked()
                                            {
                                                trigger_eac_quick = true;
                                            }
                                        },
                                    );
                                });
                                // Row 2: full-width kernel/status line with clean ellipsis truncation so
                                // long kernel names never collide with the Boot button.
                                ui.add(
                                    egui::Label::new(widgets::rich(
                                        ui,
                                        pill_sub,
                                        Txt::Small,
                                        t.text_muted,
                                    ))
                                    .truncate(),
                                );
                            });
                        });
                    ui.add_space(space::SM);
                }
                for p in Page::BOTTOM {
                    entry(self, ui, p);
                }
                ui.add_space(space::MD - space::XS);
                guardline(ui, self.tr(Key::GUI_GUARD_QUIET), &t);
            });
        if trigger_eac_quick {
            self.request_eac_boot_next_confirm(ui.ctx());
        }
    }
}

/// The Arch-blue badge with a black ring and black check on the logo's lower right corner.
fn badge(ui: &Ui, icon_box: Rect, t: &Tokens) {
    let side = size::APP_ICON * size::BADGE_SHARE;
    let b = Rect::from_min_size(
        pos2(
            icon_box.right() + size::BADGE_OUT - side,
            icon_box.bottom() + size::BADGE_OUT - side,
        ),
        vec2(side, side),
    );
    let k = side / size::BADGE_BOX;
    let p = ui.painter();
    let c = b.center();
    p.circle(
        c,
        size::BADGE_R * k,
        t.badge_fill,
        Stroke::new(size::BADGE_RING * k, t.badge_check),
    );
    let pts: Vec<egui::Pos2> = size::BADGE_CHECK
        .iter()
        .map(|[x, y]| pos2(b.left() + x * k, b.top() + y * k))
        .collect();
    p.add(egui::Shape::line(
        pts,
        Stroke::new(size::BADGE_CHECK_W * k, t.badge_check),
    ));
}

/// The red updates-pending badge with a black ring and black downward arrow on the logo's lower
/// right corner.
fn badge_pending(ui: &Ui, icon_box: Rect, t: &Tokens) {
    let side = size::APP_ICON * size::BADGE_SHARE;
    let b = Rect::from_min_size(
        pos2(
            icon_box.right() + size::BADGE_OUT - side,
            icon_box.bottom() + size::BADGE_OUT - side,
        ),
        vec2(side, side),
    );
    let k = side / size::BADGE_BOX;
    let p = ui.painter();
    let c = b.center();
    p.circle(
        c,
        size::BADGE_R * k,
        t.badge_pending_fill,
        Stroke::new(size::BADGE_RING * k, t.badge_check),
    );
    let shaft: Vec<egui::Pos2> = size::BADGE_DOWN_SHAFT
        .iter()
        .map(|[x, y]| pos2(b.left() + x * k, b.top() + y * k))
        .collect();
    let chevron: Vec<egui::Pos2> = size::BADGE_DOWN_CHEVRON
        .iter()
        .map(|[x, y]| pos2(b.left() + x * k, b.top() + y * k))
        .collect();
    p.add(egui::Shape::line(
        shaft,
        Stroke::new(size::BADGE_CHECK_W * k, t.badge_check),
    ));
    p.add(egui::Shape::line(
        chevron,
        Stroke::new(size::BADGE_CHECK_W * k, t.badge_check),
    ));
}

/// The RustGuard line at the bottom of the sidebar (`.guardline`).
fn guardline(ui: &mut Ui, s: &str, t: &Tokens) {
    Frame::new()
        .fill(t.surface)
        .stroke(Stroke::new(t.line, t.border))
        .corner_radius(theme::paint::corner(t.r(theme::radius::LG)))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = space::MD;
                crate::icons::show(ui, Icon::Shield, size::ICON_MD, t.success);
                widgets::label(ui, s, Txt::Small, t.text_muted);
            });
        });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        if let Some(start) = self.measure {
            crate::measure::before(self.frames + 1, start);
        }
        self.draw(ui);
        if let Some(start) = self.measure {
            crate::measure::after(ui.ctx(), self.frames, start);
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        self.installed
            .map(|i| i.tokens.base)
            .unwrap_or_else(|| Tokens::of(Look::Frost, Mode::Dark).base)
            .to_normalized_gamma_f32()
    }
}

fn read_apt_sources_text(root: &SysRoot) -> String {
    let mut out = String::new();
    if let Ok(main_list) = std::fs::read_to_string(root.path("/etc/apt/sources.list")) {
        out.push_str(&main_list);
        out.push('\n');
    }
    if let Ok(rd) = std::fs::read_dir(root.path("/etc/apt/sources.list.d")) {
        for entry in rd.flatten() {
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if matches!(ext, "list" | "sources")
                && let Ok(text) = std::fs::read_to_string(&path)
            {
                out.push_str(&text);
                out.push('\n');
            }
        }
    }
    out
}

fn load_live_facts(root: &SysRoot, runner: &dyn CommandRunner) -> Facts {
    let os_release = std::fs::read_to_string(root.path("/etc/os-release")).ok();
    let apt_sources = read_apt_sources_text(root);
    let system = os_release.as_deref().and_then(pretty_name);
    let brand_release = os_release
        .as_deref()
        .and_then(|text| debian_brand_release(text, &apt_sources));
    let kernel = kernel::running(root).map(|k| k.release);
    let free_root = runner
        .run(
            &Cmd::parsed(preflight::DF)
                .args(["-B1", "/"])
                .timeout(Duration::from_secs(5)),
        )
        .ok()
        .filter(|out| !out.timed_out && out.success())
        .and_then(|out| free_on_root(&out.stdout_text()));
    Facts {
        system,
        brand_release,
        kernel,
        free_root,
    }
}

fn sample_kernels_model() -> pages::kernels::KernelPageModel {
    let running = KernelRelease::parse("7.3.5+deb14-amd64");
    let spare = KernelRelease::parse("7.3.3+deb14-amd64");
    let mut installed = Vec::new();
    if let Some(k) = spare {
        installed.push(k);
    }
    if let Some(k) = running.clone() {
        installed.push(k);
    }
    let retention = running
        .as_ref()
        .map(|run| cachyos::plan_retention(run, &installed));
    pages::kernels::KernelPageModel {
        running,
        installed,
        boot_free_bytes: Some(420 * 1000 * 1000),
        boot_total_bytes: Some(1_000 * 1000 * 1000),
        nvidia_loaded: Some("620.73.04".to_owned()),
        nvidia_installed: Some("620.73.04".to_owned()),
        secureboot: Some(pages::kernels::SecureBootStatus {
            secure_boot: SecureBoot::Enabled,
            mok_state: MokState::Enrolled,
            keypair: Some(KeyPair {
                key: PathBuf::from("/var/lib/dkms/mok.key"),
                cert: PathBuf::from("/var/lib/dkms/mok.pub"),
            }),
        }),
        unsigned_dkms: Vec::new(),
        cpu_level: Some(CpuLevel::V3),
        boot_triads: BTreeMap::new(),
        retention,
        lockdown_risk: None,
        eac: None,
        deckify_supported: false,
    }
}

fn sample_doctor_report() -> DoctorReport {
    DoctorReport {
        overall: CheckStatus::Warn,
        findings: vec![
            DoctorFinding {
                id: "packages.dpkg".to_owned(),
                category: DoctorCategory::Packages,
                status: CheckStatus::Ok,
                summary: "The package database is healthy.".to_owned(),
                detail: "No interrupted installations, broken packages, or active package locks were found.".to_owned(),
                suggestion: None,
                needs_root: false,
            },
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
                status: CheckStatus::Info,
                summary: "Your account can request administrator access via sudo.".to_owned(),
                detail: "Account is listed in the sudo group (checked via id -Gn).".to_owned(),
                suggestion: None,
                needs_root: false,
            },
        ],
    }
}

fn sample_sources_report() -> SourcesReport {
    let entries = vec![SourceEntry {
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
    }];
    sources::analyze(&entries, Vec::new())
}

fn sample_conffiles() -> (ConffileScan, BTreeMap<PathBuf, DiffPreview>) {
    let shadow_path = PathBuf::from("/etc/shadow.dpkg-dist");
    let ssh_path = PathBuf::from("/etc/ssh/sshd_config.dpkg-dist");

    let scan = ConffileScan {
        entries: vec![
            ConffileEntry {
                artifact_path: shadow_path.clone(),
                base_path: PathBuf::from("/etc/shadow"),
                base_exists: true,
                kind: ArtifactKind::DpkgDist,
                group: ConffileGroup::AuthAndAccess,
                sensitive: true,
                owner: Some("passwd".to_owned()),
                recommendation: Recommendation::KeepMine,
                reason: "This is a sensitive security or login file, so keep your current version to avoid losing access.".to_owned(),
            },
            ConffileEntry {
                artifact_path: ssh_path.clone(),
                base_path: PathBuf::from("/etc/ssh/sshd_config"),
                base_exists: true,
                kind: ArtifactKind::DpkgDist,
                group: ConffileGroup::AuthAndAccess,
                sensitive: false,
                owner: Some("openssh-server".to_owned()),
                recommendation: Recommendation::ReviewMerge,
                reason: "Your file differs from the newer package version, so review the differences before deciding which to keep.".to_owned(),
            },
        ],
        warnings: Vec::new(),
    };

    let mut previews = BTreeMap::new();
    previews.insert(shadow_path, DiffPreview::Redacted);
    previews.insert(
        ssh_path,
        DiffPreview::Diff("-PermitRootLogin no\n+PermitRootLogin prohibit-password\n".to_owned()),
    );

    (scan, previews)
}

fn sample_held_judgements() -> Vec<Judgement> {
    vec![
        Judgement {
            package: "gimp".to_owned(),
            source: Some("gimp".to_owned()),
            verdict: Verdict::Transition {
                transition: "libgimp3".to_owned(),
                affected: 41,
                removes: vec!["gimp-plugin-registry".to_owned()],
            },
            feed_unchecked: false,
            age_days: Some(5),
            why_not: Some("depends on libgimp-3.0-0t64".to_owned()),
        },
        Judgement {
            package: "mesa-vulkan-drivers".to_owned(),
            source: Some("mesa".to_owned()),
            verdict: Verdict::CanInstallNow {
                adds: vec!["libspirv-llvm-translator19".to_owned()],
                upgrades: vec!["mesa-vulkan-drivers".to_owned()],
                command: "sudo apt install mesa-vulkan-drivers".to_owned(),
            },
            feed_unchecked: false,
            age_days: Some(2),
            why_not: None,
        },
    ]
}

fn sample_tweak_status(id: TweakId, state: TweakState) -> TweakStatus {
    let spec = tweak_spec(id);
    let resolved_path = match spec.scope {
        TweakScope::System => PathBuf::from(spec.target_path),
        TweakScope::User => PathBuf::from("/home/user").join(spec.target_path),
    };
    TweakStatus {
        spec,
        resolved_path,
        state,
    }
}

fn sample_tweak_statuses() -> Vec<TweakStatus> {
    vec![
        sample_tweak_status(TweakId::PipewireQuantum, TweakState::Applied),
        sample_tweak_status(TweakId::ShaderDiskCache, TweakState::NotApplied),
        sample_tweak_status(TweakId::FileLimits, TweakState::Applied),
        sample_tweak_status(TweakId::TcpBbr, TweakState::ModifiedByUsOutdated),
        sample_tweak_status(TweakId::FastBootShutdown, TweakState::UnmanagedConflict),
    ]
}

fn sample_appimage_fuse() -> FuseStatus {
    FuseStatus {
        dev_fuse_present: true,
        libfuse2_installed: false,
        advice: Some(
            "libfuse2t64 is not installed; older AppImages require it: sudo apt install libfuse2t64"
                .to_owned(),
        ),
    }
}

fn sample_appimages() -> Vec<DiscoveredAppImage> {
    vec![
        DiscoveredAppImage {
            path: PathBuf::from("/home/user/Applications/Obsidian.AppImage"),
            size_bytes: 120_000_000,
            prev_path: Some(PathBuf::from(
                "/home/user/Applications/Obsidian.AppImage.prev",
            )),
            prev_size_bytes: 115_000_000,
            manager: ExternalManager::DebianUpdate,
            desktop_entry: Some(PathBuf::from(
                "/home/user/.local/share/applications/debian-update-obsidian.desktop",
            )),
            elf_meta: Some(ElfAppImageMeta {
                upd_info: Some(
                    "gh-releases-zsync|obsidianmd|obsidian-releases|latest|Obsidian-*.AppImage.zsync"
                        .to_owned(),
                ),
                has_sha256_sig: true,
                has_sig_key: true,
            }),
            update_source: UpdateSource::GhReleasesZsync {
                owner: "obsidianmd".to_owned(),
                repo: "obsidian-releases".to_owned(),
                tag: "latest".to_owned(),
                pattern: "Obsidian-*.AppImage.zsync".to_owned(),
            },
        },
        DiscoveredAppImage {
            path: PathBuf::from("/home/user/Applications/Heroic.AppImage"),
            size_bytes: 95_000_000,
            prev_path: None,
            prev_size_bytes: 0,
            manager: ExternalManager::GearLever,
            desktop_entry: Some(PathBuf::from(
                "/home/user/.local/share/applications/gearlever_heroic.desktop",
            )),
            elf_meta: None,
            update_source: UpdateSource::ElectronUpdater {
                manifest_url: "https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher/releases/latest/download/latest-linux.yml".to_owned(),
            },
        },
        DiscoveredAppImage {
            path: PathBuf::from("/home/user/Applications/Standalone.AppImage"),
            size_bytes: 42_000_000,
            prev_path: None,
            prev_size_bytes: 0,
            manager: ExternalManager::Unmanaged,
            desktop_entry: None,
            elf_meta: None,
            update_source: UpdateSource::None,
        },
    ]
}

fn sample_nvidia_model() -> pages::nvidia::NvidiaPageModel {
    pages::nvidia::NvidiaPageModel {
        hardware: NvidiaHardware {
            pci_gpu_present: true,
            loaded_version: Some("620.73.04".to_owned()),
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
            userspace_version: Some("620.73.04".to_owned()),
            per_kernel: vec![
                KernelModulePlan {
                    kernel_release: "7.3.5-cachyos".to_owned(),
                    is_cachyos: true,
                    required_source: ModuleSource::CachyOsPrebuilt,
                    module_present: true,
                    module_version: Some("620.73.04".to_owned()),
                    ok: true,
                    reason: "CachyOS prebuilt module matches userspace version 620.73.04".to_owned(),
                },
                KernelModulePlan {
                    kernel_release: "7.3.5+deb14-amd64".to_owned(),
                    is_cachyos: false,
                    required_source: ModuleSource::Dkms,
                    module_present: true,
                    module_version: Some("620.73.04".to_owned()),
                    ok: true,
                    reason: "DKMS module matches userspace version 620.73.04".to_owned(),
                },
            ],
            summary: "NVIDIA driver 620.73.04 is coherent across userspace and all 2 installed kernel(s).".to_owned(),
        },
    }
}

struct SampleNoopRunner;
impl CommandRunner for SampleNoopRunner {
    fn run(&self, _cmd: &Cmd) -> std::io::Result<Output> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "deterministic sample fixture",
        ))
    }
}

fn sample_pci_nvidia_gpus() -> Vec<PciNvidiaGpu> {
    vec![PciNvidiaGpu {
        slot: "0000:01:00.0".to_owned(),
        device_id: 0x2684,
        generation: nvidia::classify_pci_device_id(0x2684),
    }]
}

fn sample_nvidia_full_model(
    base: pages::nvidia::NvidiaPageModel,
    pci_gpus: &[PciNvidiaGpu],
) -> pages::nvidia::NvidiaFullModel {
    let mut obs = Vec::new();
    if let Some(k) = KernelRelease::parse("7.3.5-cachyos") {
        obs.push(KernelDkmsObservation {
            kernel: k,
            headers_present: true,
            prebuilt_module_version: Some("620.73.04".to_owned()),
            cachyos_ships_prebuilt: true,
            dkms_built_version: None,
        });
    }
    if let Some(k) = KernelRelease::parse("7.3.5+deb14-amd64") {
        obs.push(KernelDkmsObservation {
            kernel: k,
            headers_present: true,
            prebuilt_module_version: None,
            cachyos_ships_prebuilt: false,
            dkms_built_version: Some("620.73.04".to_owned()),
        });
    }
    let matrix = nvidia::plan_dkms_kernel_matrix("620.73.04", &obs).ok();
    let root = SysRoot::at(PathBuf::from("/nonexistent-sample-root"));
    let one_click = nvidia::plan_nvidia_one_click_flow(
        &root,
        &SampleNoopRunner,
        &NvidiaOneClickInput {
            hardware: base.hardware.clone(),
            pci_gpus: pci_gpus.to_vec(),
            cpu_level: CpuLevel::V3,
            driver_version: "620.73.04".to_owned(),
            kernels: obs,
            include_i386: true,
            allow_legacy_470xx: false,
            secure_boot: SecureBoot::Enabled,
            mok_state: MokState::Enrolled,
            mok_keypair: Some(KeyPair {
                key: PathBuf::from("/var/lib/dkms/mok.key"),
                cert: PathBuf::from("/var/lib/dkms/mok.pub"),
            }),
            dkms_available: true,
            enrolled_mok_cns: None,
            manifest_path: PathBuf::from("/var/cache/debian-update/nvidia.json"),
            manifest_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
        },
    );

    pages::nvidia::NvidiaFullModel {
        base,
        advice: nvidia::advise_driver_for_hardware(pci_gpus),
        dkms_matrix: matrix,
        one_click: Some(one_click),
    }
}

fn sample_hyprland_desktop() -> pages::curated::HyprlandDesktopOverview {
    let pkgs: Vec<DpkgPackage> = [
        "hyprland",
        "hyprlock",
        "xdg-desktop-portal-hyprland",
        "kitty",
        "hyprpolkitagent",
        "noctalia",
        "hypridle",
        "xwayland",
        "nvidia-vaapi-driver",
    ]
    .into_iter()
    .map(|name| DpkgPackage {
        name: name.to_owned(),
        version: match name {
            "hyprland" => "0.57.2+ds-1".to_owned(),
            "noctalia" => "5.6.0-1~norse1".to_owned(),
            _ => "1.0-1".to_owned(),
        },
        arch: "amd64".to_owned(),
        status: "ii ".to_owned(),
        source: name.to_owned(),
    })
    .collect();
    let root = SysRoot::at(PathBuf::from("/nonexistent-sample-root"));
    let mut readiness = core_curated::assess_hyprland_session_readiness(&pkgs, &root, true);
    // Keep the deterministic sample fixture calm and ready.
    readiness.wayland_session_desktop_present = true;
    readiness.nvidia_drm_modeset_enabled = Some(true);
    readiness.missing.clear();
    readiness.warnings.clear();
    readiness.session_ready = true;
    let pairing =
        noctalia_sync::assess_hyprland_noctalia_pairing(Some("0.57.2+ds-1"), Some("5.6.0"), None);
    pages::curated::HyprlandDesktopOverview {
        readiness,
        gpu_profile: GpuProfile::SingleNvidia,
        deploy_plan: None,
        pairing,
        norse_cursor_installed: true,
        checking_noctalia_latest: false,
        installing_hyprland_noctalia: false,
        noctalia_check_error: None,
    }
}

fn sample_curated_gaming_apps() -> (Vec<CuratedAppView>, DmemCgroupProbe) {
    let mut desktops = BTreeSet::new();
    desktops.insert(DesktopKind::Hyprland);
    let dmem = DmemCgroupProbe {
        kernel_dmem_controller: true,
        driver_capable: true,
        driver_reason:
            "NVIDIA open kernel driver 620.73.04 (>= 615) supports dmem cgroup VRAM management."
                .to_owned(),
        eligible: true,
    };
    let apps = curated_apps::curated_apps_for_environment(&desktops, &dmem);
    (apps, dmem)
}

fn sample_multilib_report() -> MultilibReport {
    let recommended: Vec<String> =
        multilib::recommended_multilib_packages(GpuMultilibKind::Nvidia, false)
            .into_iter()
            .map(str::to_owned)
            .collect();
    let installed_i386: Vec<String> = recommended
        .iter()
        .filter(|pkg| pkg.as_str() != "libvulkan1:i386")
        .cloned()
        .collect();
    let missing_i386 = vec!["libvulkan1:i386".to_owned()];
    MultilibReport {
        i386_enabled: true,
        foreign_arches: vec!["i386".to_owned()],
        has_i386_apt_lists: true,
        gpu_kind: GpuMultilibKind::Nvidia,
        recommended_packages: recommended,
        installed_i386,
        missing_i386,
        state: MultilibState::ArchEnabledMissingLibs,
        notes: vec![
            "i386 multiarch is enabled, but 1 recommended official Debian :i386 package(s) are not installed.".to_owned(),
            "NVIDIA GPU detected: ensure 32-bit libnvidia-gl / nvidia-driver-libs:i386 packages match the exact installed 64-bit NVIDIA driver version to preserve single-version coherence (see nvidia.rs).".to_owned(),
        ],
    }
}

fn sample_extrepos() -> Vec<ExtrepoEntry> {
    vec![
        ExtrepoEntry {
            name: "librewolf".to_owned(),
            enabled: true,
            source_file: Some(PathBuf::from(
                "/etc/apt/sources.list.d/extrepo_librewolf.sources",
            )),
            description: Some("LibreWolf official signed APT repository".to_owned()),
        },
        ExtrepoEntry {
            name: "docker_ce".to_owned(),
            enabled: false,
            source_file: Some(PathBuf::from(
                "/etc/apt/sources.list.d/extrepo_docker_ce.sources",
            )),
            description: Some("Docker CE official APT repository".to_owned()),
        },
    ]
}

fn sample_debget_pkgs() -> Vec<DebGetPackage> {
    vec![
        DebGetPackage {
            name: "fzf".to_owned(),
            installed_version: Some("0.60.3".to_owned()),
            candidate_version: Some("0.61.0".to_owned()),
            origin: DebGetOrigin::GitHubRelease,
            warning: None,
        },
        DebGetPackage {
            name: "discord".to_owned(),
            installed_version: Some("0.0.88".to_owned()),
            candidate_version: Some("0.0.89".to_owned()),
            origin: DebGetOrigin::DirectDownloadUnverified,
            warning: Some(
                "discord comes from a direct vendor download that deb-get does not verify."
                    .to_owned(),
            ),
        },
    ]
}

fn sample_tx_history() -> Vec<TransactionRecord> {
    vec![
        TransactionRecord {
            id: "tx-2026-11-20-01".to_owned(),
            started_utc: "2026-11-20T09:14:22Z".to_owned(),
            finished_utc: Some("2026-11-20T09:16:08Z".to_owned()),
            status: TxStatus::Succeeded,
            snapshot_note: "External apt snapper hook handled pre/post snapshots.".to_owned(),
            deltas: vec![
                PackageDelta {
                    name: "mesa-vulkan-drivers".to_owned(),
                    arch: Some("amd64".to_owned()),
                    old_version: Some("25.0.5-1".to_owned()),
                    new_version: Some("25.0.6-1".to_owned()),
                    kind: DeltaKind::Upgrade,
                },
                PackageDelta {
                    name: "linux-image-amd64".to_owned(),
                    arch: Some("amd64".to_owned()),
                    old_version: Some("6.17.7+deb14-1".to_owned()),
                    new_version: Some("6.17.9+deb14-1".to_owned()),
                    kind: DeltaKind::Upgrade,
                },
            ],
        },
        TransactionRecord {
            id: "tx-2026-11-18-01".to_owned(),
            started_utc: "2026-11-18T18:42:10Z".to_owned(),
            finished_utc: Some("2026-11-18T18:42:55Z".to_owned()),
            status: TxStatus::Failed,
            snapshot_note: "No snapshot backend configured (ext4)".to_owned(),
            deltas: vec![PackageDelta {
                name: "firmware-amd-graphics".to_owned(),
                arch: Some("all".to_owned()),
                old_version: Some("20250410-2".to_owned()),
                new_version: Some("20250509-1".to_owned()),
                kind: DeltaKind::Upgrade,
            }],
        },
    ]
}

fn sample_software_model() -> pages::software::SoftwarePageModel {
    pages::software::SoftwarePageModel {
        debian_installed_count: 1482,
        flatpak_system_count: 2,
        flatpak_available: true,
        installed_flatpaks: vec![pages::software::InstalledSoftwareItem {
            id: "org.gimp.GIMP".to_owned(),
            name: "GIMP".to_owned(),
            version: "stable".to_owned(),
            origin: "flathub".to_owned(),
        }],
        installed_apt_apps: vec![pages::software::InstalledSoftwareItem {
            id: "btop".to_owned(),
            name: "btop".to_owned(),
            version: "1.4.0-1".to_owned(),
            origin: "APT".to_owned(),
        }],
    }
}

fn sample_firewall_status() -> FirewallStatus {
    FirewallStatus {
        backend: FirewallBackend::Ufw,
        active: false,
        ssh_detected: true,
        unmanaged_rules_present: false,
        detail: "UFW is installed and inactive (confirmed via ufw status). SSH server configuration detected (/etc/ssh/sshd_config, port 22).".to_owned(),
    }
}

fn sample_failed_services() -> Vec<FailedService> {
    vec![
        FailedService {
            unit: "cups.service".to_owned(),
            load_state: "loaded".to_owned(),
            active_state: "failed".to_owned(),
            sub_state: "failed".to_owned(),
            description: "CUPS Scheduler".to_owned(),
            is_protected_core: false,
            explanation:
                "cups.service is in a failed state; check its logs with journalctl -u cups.service and review its configuration."
                    .to_owned(),
        },
        FailedService {
            unit: "NetworkManager.service".to_owned(),
            load_state: "loaded".to_owned(),
            active_state: "failed".to_owned(),
            sub_state: "failed".to_owned(),
            description: "Network Manager".to_owned(),
            is_protected_core: true,
            explanation:
                "NetworkManager.service is in a failed state; check its logs with journalctl -u NetworkManager.service and review its configuration. This is a protected core system service and must not be masked."
                    .to_owned(),
        },
    ]
}

fn sample_hardware_groups() -> Vec<GroupMembership> {
    vec![
        GroupMembership {
            group: HardwareGroup::Sudo,
            name: HardwareGroup::Sudo.group_name(),
            present_on_system: true,
            user_is_member: true,
            purpose: HardwareGroup::Sudo.purpose(),
        },
        GroupMembership {
            group: HardwareGroup::Video,
            name: HardwareGroup::Video.group_name(),
            present_on_system: true,
            user_is_member: true,
            purpose: HardwareGroup::Video.purpose(),
        },
        GroupMembership {
            group: HardwareGroup::Render,
            name: HardwareGroup::Render.group_name(),
            present_on_system: true,
            user_is_member: true,
            purpose: HardwareGroup::Render.purpose(),
        },
        GroupMembership {
            group: HardwareGroup::Dialout,
            name: HardwareGroup::Dialout.group_name(),
            present_on_system: true,
            user_is_member: false,
            purpose: HardwareGroup::Dialout.purpose(),
        },
        GroupMembership {
            group: HardwareGroup::Lpadmin,
            name: HardwareGroup::Lpadmin.group_name(),
            present_on_system: true,
            user_is_member: false,
            purpose: HardwareGroup::Lpadmin.purpose(),
        },
        GroupMembership {
            group: HardwareGroup::Plugdev,
            name: HardwareGroup::Plugdev.group_name(),
            present_on_system: false,
            user_is_member: false,
            purpose: HardwareGroup::Plugdev.purpose(),
        },
    ]
}

fn sample_amd_graphics() -> pages::amd::AmdGraphicsViewModel {
    pages::amd::AmdGraphicsViewModel {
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
    }
}

fn sample_bootloader() -> pages::bootloader::BootloaderOverviewModel {
    pages::bootloader::BootloaderOverviewModel {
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
        snapper_policy: "recent".to_owned(),
        snapper_depth: 5,
        dual_verdict_summary: "DualBootReady: GRUB + Limine verified (2 kernel(s))".to_owned(),
        dracut_installed: true,
        eac: None,
        limine_zone1: debian_update_core::limine::LimineZone1Config::default(),
        installed_non_eac_kernels: vec![
            "7.3.7+deb14-amd64".to_owned(),
            "7.3.7-2-cachyos-bore".to_owned(),
        ],
        sdboot_deployed: false,
        sdboot_active: false,
        sdboot_profile: debian_update_core::sdboot::SdBootProfile::StandardShim,
        sdboot_config: debian_update_core::sdboot::SdBootConfig::default(),
        sdboot_entry_count: 0,
        sdboot_loader_conf_present: false,
        sdboot_dracut_overlay: debian_update_core::sdboot::InitramfsOverlaySupport::DracutOverlayfs,
        sdboot_installed_kernels: vec![
            "7.3.7+deb14-amd64".to_owned(),
            "7.3.7-2-cachyos-bore".to_owned(),
        ],
        refind_deployed: false,
        refind_active: false,
        refind_btrfs_driver: true,
        refind_eac_hidden: true,
        refind_signed_ok: Some(true),
        refind_config: debian_update_core::refind::RefindConfig::default(),
        refind_installed_kernels: vec![
            "7.3.7+deb14-amd64".to_owned(),
            "7.3.7-2-cachyos-bore".to_owned(),
        ],
    }
}

fn sample_disks_model() -> DisksPageModel {
    DisksPageModel {
        partitions: vec![
            DiskPartitionView {
                device_path: "/dev/nvme0n1p2".to_owned(),
                label: "Debian".to_owned(),
                disk_model: "Samsung 990 PRO 2TB".to_owned(),
                uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                partuuid: Some("aaaa1111-2222-3333-4444-555555555555".to_owned()),
                fs_label: Some("Debian".to_owned()),
                fs_type: "btrfs".to_owned(),
                transport: "NVMe".to_owned(),
                size_bytes: 512 * 1024 * 1024 * 1024,
                mount_point: Some("/".to_owned()),
                is_mounted: true,
                is_managed: false,
                is_system_locked: true,
                lock_reason: Some("Active system mount (/)".to_owned()),
                fstab_unmanaged: false,
                existing_identify_as: None,
                existing_fstab_options: None,
                existing_fstab_passno: None,
            },
            DiskPartitionView {
                device_path: "/dev/nvme1n1p1".to_owned(),
                label: "Games".to_owned(),
                disk_model: "WD Black SN850X 2TB".to_owned(),
                uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned(),
                partuuid: Some("bbbb1111-2222-3333-4444-555555555555".to_owned()),
                fs_label: Some("Games".to_owned()),
                fs_type: "ext4".to_owned(),
                transport: "NVMe".to_owned(),
                size_bytes: 2 * 1024 * 1024 * 1024 * 1024,
                mount_point: Some("/mnt/Games".to_owned()),
                is_mounted: true,
                is_managed: true,
                is_system_locked: false,
                lock_reason: None,
                fstab_unmanaged: false,
                existing_identify_as: Some(DiskIdentifyAs::Uuid),
                existing_fstab_options: Some(
                    "rw,exec,noatime,nofail,x-systemd.device-timeout=10s,x-gvfs-show,x-gvfs-name=Games"
                        .to_owned(),
                ),
                existing_fstab_passno: Some(0),
            },
        ],
        write_gate_open: true,
        owner_uid: 1000,
        owner_gid: 1000,
        status_banner: None,
    }
}

fn sample_snapshots_model(transactions: &[TransactionRecord]) -> SnapshotsPageModel {
    SnapshotsPageModel {
        apt_hook_present: true,
        apt_hook_path: Some("/etc/apt/apt.conf.d/80snapper".to_owned()),
        snapper_configured: true,
        root_fs: Some("btrfs".to_owned()),
        status_note: None,
        snapshots: vec![SnapshotRow {
            number: 42,
            kind: "pre".to_owned(),
            date: "2026-12-04 14:22".to_owned(),
            description: "apt".to_owned(),
            cleanup: Some("number".to_owned()),
        }],
        transactions: transactions.to_vec(),
    }
}

fn sample_firmware_model() -> FirmwarePageModel {
    FirmwarePageModel {
        log_access: FirmwareLogAccess::Readable,
        missing: Vec::new(),
        running_kernel: Some("7.3.5-amd64".to_owned()),
    }
}

fn sample_printers_report() -> PrintersReport {
    PrintersReport {
        stack: CupsStackStatus {
            cups_installed: true,
            avahi_installed: true,
            cups_browsed_installed: true,
            ipp_usb_installed: true,
            cups_service: ServiceState::Active,
            avahi_service: ServiceState::Active,
            cups_browsed_service: ServiceState::Active,
        },
        configured: vec![ConfiguredPrinter {
            name: "Office_Laser".to_owned(),
            state: PrinterState::Idle,
            state_detail: "is idle. enabled since Fri 04 Dec 2026".to_owned(),
            device_uri: "ipps://192.168.1.50:443/ipp/print".to_owned(),
            accepting_jobs: true,
            is_default: true,
            active_jobs: 0,
        }],
        jobs: Vec::new(),
        discovered: vec![DiscoveredPrinter {
            suggested_name: "Brother_HL_L2350DW".to_owned(),
            display_name: "Brother HL-L2350DW".to_owned(),
            device_uri: "ipp://192.168.1.77:631/ipp/print".to_owned(),
            transport: DiscoveryTransport::Ipp,
            driverless: true,
            model_hint: Some("Brother HL-L2350DW series".to_owned()),
            already_configured: false,
        }],
        discovery_notes: Vec::new(),
        scanner_stack: debian_update_core::scanner::ScannerStackStatus::default(),
        telemetry: std::collections::BTreeMap::new(),
        maintenance_log: Vec::new(),
        hplip_available: false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MixedArchivesDialogResult {
    Open,
    AllowOnce,
    AllowPermanently,
    OpenSources,
    Cancel,
}

fn show_mixed_archives_dialog(
    ctx: &egui::Context,
    t: &Tokens,
    gate: &PendingMixedArchiveGate,
    source_details: &[String],
    i18n: &I18n,
) -> MixedArchivesDialogResult {
    let mut result = MixedArchivesDialogResult::Open;
    if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
        return MixedArchivesDialogResult::Cancel;
    }

    let screen = ctx.content_rect();

    egui::Area::new(Id::unique("debian-update-gui-mixed-archives-scrim"))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            if ui.is_rect_visible(rect) {
                ui.painter()
                    .rect_filled(rect, egui::CornerRadius::ZERO, t.scrim);
            }
            if resp.clicked() {
                result = MixedArchivesDialogResult::Cancel;
            }
        });

    let card_w = (screen.width() - 2.0 * space::XXL).clamp(360.0, 520.0);
    let r = t.r(theme::radius::XXL);

    egui::Area::new(Id::unique("debian-update-gui-mixed-archives-modal"))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .show(ctx, |ui| {
            Frame::new()
                .fill(t.overlay)
                .stroke(Stroke::new(t.line, t.border))
                .corner_radius(egui::CornerRadius::same(r.round() as u8))
                .shadow(egui::Shadow {
                    offset: [0, 14],
                    blur: 36,
                    spread: 0,
                    color: t.shadow_window,
                })
                .inner_margin(Margin::same(space::XXL as i8))
                .show(ui, |ui| {
                    ui.set_width(card_w);
                    ui.spacing_mut().item_spacing.y = space::MD;

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        widgets::badge(ui, "RustGuard", Tone::Neutral, Some(Icon::Shield));
                        widgets::label(
                            ui,
                            i18n.get(Key::GUI_MIXED_DIALOG_TITLE),
                            Txt::Heading,
                            t.text_strong,
                        );
                    });

                    widgets::label(ui, i18n.get(Key::GUI_MIXED_DIALOG_BODY), Txt::Body, t.text);

                    Frame::new()
                        .fill(t.surface)
                        .stroke(Stroke::new(t.line, t.border))
                        .corner_radius(egui::CornerRadius::same(
                            t.r(theme::radius::MD).round() as u8
                        ))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            if source_details.is_empty() {
                                widgets::label(ui, &gate.reason, Txt::Small, t.text_muted);
                            } else {
                                for detail in source_details {
                                    widgets::label(ui, detail, Txt::Mono, t.text_muted);
                                }
                            }
                        });

                    ui.add_space(space::XS);
                    let has_retry_action = !matches!(gate.action, PendingMixedArchiveAction::None);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = space::SM;
                        if has_retry_action
                            && widgets::button(
                                ui,
                                i18n.get(Key::GUI_MIXED_ALLOW_ONCE),
                                Some(Icon::Check),
                                Kind::Primary,
                                Size::Normal,
                            )
                            .clicked()
                        {
                            result = MixedArchivesDialogResult::AllowOnce;
                        }
                        if widgets::button(
                            ui,
                            i18n.get(Key::GUI_MIXED_ALLOW_PERMANENTLY),
                            Some(Icon::Shield),
                            if has_retry_action {
                                Kind::Normal
                            } else {
                                Kind::Primary
                            },
                            Size::Normal,
                        )
                        .clicked()
                        {
                            result = MixedArchivesDialogResult::AllowPermanently;
                        }
                        if widgets::button(
                            ui,
                            i18n.get(Key::GUI_MIXED_OPEN_SOURCES),
                            Some(Icon::Globe),
                            Kind::Normal,
                            Size::Normal,
                        )
                        .clicked()
                        {
                            result = MixedArchivesDialogResult::OpenSources;
                        }
                        if widgets::button(
                            ui,
                            i18n.get(Key::GUI_MIXED_CANCEL),
                            None,
                            Kind::Ghost,
                            Size::Normal,
                        )
                        .clicked()
                        {
                            result = MixedArchivesDialogResult::Cancel;
                        }
                    });
                });
        });

    result
}

#[cfg(test)]
mod mixed_archives_gate_tests {
    use super::*;
    use debian_update_core::distro::{DebianBase, DebianTrack, DistroKind, DistroProfile};
    use debian_update_core::testkit::TempDir;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    fn mixed_popos_profile() -> DistroProfile {
        let tmp = TempDir::new("gui-mixed-popos").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/etc/apt/sources.list.d")).expect("mkdir");
        std::fs::create_dir_all(root.path("/etc/kernelstub")).expect("mkdir");
        std::fs::write(
            root.path("/etc/os-release"),
            "ID=pop\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\nPRETTY_NAME=\"Pop!_OS 26.04 LTS\"\n",
        )
        .expect("write os-release");
        std::fs::write(root.path("/etc/kernelstub/configuration"), "{}").expect("write");
        std::fs::write(
            root.path("/etc/apt/sources.list.d/system.sources"),
            "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: resolute resolute-updates\nComponents: main\n",
        )
        .expect("write");
        std::fs::write(
            root.path("/etc/apt/sources.list.d/stonking-pin.sources"),
            "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: stonking\nComponents: main\n",
        )
        .expect("write");
        let profile = DistroProfile::detect(&root);
        assert_eq!(profile.kind, DistroKind::PopOs);
        assert_eq!(profile.base, DebianBase::UbuntuResolute2604);
        assert_eq!(profile.track, DebianTrack::UbuntuFrankenMixed);
        profile
    }

    #[test]
    fn mixed_archives_warngate_modal_supports_cancel_allow_once_and_allow_permanently() {
        let profile = mixed_popos_profile();
        let mut app = App::new(I18n::new("en"), Model::captured());
        app.set_distro_profile(profile);
        app.capture_actions = true;
        app.settings.auto_include_safe_held = false;
        assert!(!app.settings.allow_mixed_archives);

        let mut h = Harness::builder()
            .with_size([1080.0, 760.0])
            .build_eframe(|_cc| app);
        h.run();

        // Trigger apply plan -> opens 3-button WarnGate modal without dispatching yet.
        let ctx = h.ctx.clone();
        h.state_mut().trigger_apply_plan(&ctx);
        h.run();
        assert!(h.state().pending_mixed_archive_gate.is_some());
        assert!(h.state().captured_actions.is_empty());

        // Cancel closes dialog and dispatches nothing.
        h.query_by_role_and_label(Role::Button, "Cancel")
            .expect("Cancel button")
            .click();
        h.run();
        assert!(h.state().pending_mixed_archive_gate.is_none());
        assert!(h.state().captured_actions.is_empty());
        assert!(!h.state().settings.allow_mixed_archives);

        // Trigger again -> click "Allow once" -> runs with allow_mixed_archives: true, full_upgrade: false,
        // and keeps settings.allow_mixed_archives == false.
        let ctx = h.ctx.clone();
        h.state_mut().trigger_apply_plan(&ctx);
        h.run();
        h.query_by_role_and_label(Role::Button, "Allow once")
            .expect("Allow once button")
            .click();
        h.run();
        assert!(!h.state().settings.allow_mixed_archives);
        assert_eq!(h.state().captured_actions.len(), 1);
        match &h.state().captured_actions[0] {
            ActionRequest::RunUnifiedUpdate {
                allow_mixed_archives,
                full_upgrade,
                ..
            } => {
                assert!(*allow_mixed_archives);
                assert!(!*full_upgrade);
            }
            other => panic!("expected RunUnifiedUpdate, got {other:?}"),
        }

        // Trigger again -> click "Allow permanently" -> sets settings.allow_mixed_archives = true and runs.
        h.state_mut().captured_actions.clear();
        let ctx = h.ctx.clone();
        h.state_mut().trigger_apply_plan(&ctx);
        h.run();
        assert!(h.query_by_label("RustGuard").is_some());
        assert!(h.query_by_label("franken-mixed-sources").is_none());
        assert!(
            h.query_by_role_and_label(Role::Button, "Open Software Sources")
                .is_some()
        );
        h.query_by_role_and_label(Role::Button, "Allow permanently")
            .expect("Allow permanently button")
            .click();
        h.run();
        assert!(h.state().settings.allow_mixed_archives);
        assert_eq!(h.state().captured_actions.len(), 1);
    }

    #[test]
    fn mixed_archives_helper_failure_opens_gate_with_source_details_and_open_sources() {
        let tmp = TempDir::new("gui-mixed-helper-fail").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/etc/apt/sources.list.d")).expect("mkdir");
        std::fs::create_dir_all(root.path("/etc/kernelstub")).expect("mkdir");
        std::fs::write(
            root.path("/etc/os-release"),
            "ID=pop\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\nPRETTY_NAME=\"Pop!_OS 26.04 LTS\"\n",
        )
        .expect("write os-release");
        std::fs::write(root.path("/etc/kernelstub/configuration"), "{}").expect("write");
        std::fs::write(
            root.path("/etc/apt/sources.list.d/system.sources"),
            "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: resolute resolute-updates\nComponents: main\n",
        )
        .expect("write");
        std::fs::write(
            root.path("/etc/apt/sources.list.d/stonking-pin.sources"),
            "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: stonking\nComponents: main\n",
        )
        .expect("write");
        let profile = DistroProfile::detect(&root);
        let sources_report = debian_update_core::sources::inspect(&root);
        let details = debian_update_core::sources::mixed_archive_source_details(&sources_report);
        assert!(!details.is_empty());

        let mut app = App::new(I18n::new("en"), Model::captured());
        app.set_distro_profile(profile);
        app.sources_report = sources_report;

        let mut h = Harness::builder()
            .with_size([1080.0, 760.0])
            .build_eframe(|_cc| app);
        h.run();

        let ctx = h.ctx.clone();
        let failed = HelperRunOutcome {
            verb: HelperVerb::ApplyPlan,
            exit: HelperExitKind::Failed {
                code: Some(1),
                message: "Mixed release archives are active.".to_owned(),
            },
            events: Vec::new(),
            stderr: String::new(),
        };
        assert!(!h.state_mut().handle_helper_finished(&ctx, failed));
        h.run();

        assert!(
            h.state().active_dialog.is_none(),
            "Mixed release archives helper failure must not open RustGuardFailure modal"
        );
        assert!(h.state().pending_mixed_archive_gate.is_some());
        assert!(h.query_by_label(&details[0]).is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Allow once")
                .is_none()
        );

        h.query_by_role_and_label(Role::Button, "Open Software Sources")
            .expect("Open Software Sources button")
            .click();
        h.run();
        assert!(h.state().pending_mixed_archive_gate.is_none());
        assert_eq!(h.state().page, Page::Tools);
        assert_eq!(h.state().doctor_tab, DoctorTab::Sources);
    }
}

#[cfg(test)]
mod eac_quick_action_tests {
    use super::*;
    use crate::pages::bootloader::EacBootloaderStatus;
    use debian_update_core::eac::EacVerdict;
    use eframe::egui::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    fn stage_eac(app: &mut App, kernel: Option<&str>, staged: bool) {
        app.bootloader.eac = Some(EacBootloaderStatus {
            verdict: EacVerdict::Ready,
            eac_kernel_installed: kernel.map(str::to_owned),
            cert_enrolled_uefi_db: true,
            tpm2_present: true,
            iommu_enforcing: true,
            secure_boot_enabled: true,
            recovery_key_risk: false,
            eac_boot_entry_staged: staged,
            findings: Vec::new(),
        });
    }

    #[test]
    fn eac_quick_action_is_completely_absent_when_eac_not_installed_or_unstaged() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        assert_eq!(app.eac_quick_action_state(), None);

        stage_eac(&mut app, Some("7.3.7-3-cachyos-eac"), false);
        assert_eq!(app.eac_quick_action_state(), None);

        stage_eac(&mut app, None, true);
        assert_eq!(app.eac_quick_action_state(), None);

        let mut h = Harness::builder()
            .with_size(vec2(1180.0, 740.0))
            .build_eframe(move |_| app);
        h.run_steps(2);
        assert!(h.query_by_label("Reboot into EAC").is_none());
        assert!(h.query_by_label("EAC mode").is_none());
    }

    #[test]
    fn eac_quick_action_renders_overview_and_sidebar_when_staged_and_confirms_bootnext() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        stage_eac(&mut app, Some("7.3.7-3-cachyos-eac"), true);
        app.model.facts.kernel = Some("7.3.3-deb14-amd64".to_owned());

        let state = app.eac_quick_action_state().expect("EAC staged");
        assert_eq!(state.kernel, "7.3.7-3-cachyos-eac");
        assert!(!state.running_eac);

        let mut h = Harness::builder()
            .with_size(vec2(1180.0, 740.0))
            .build_eframe(move |_| app);
        h.run_steps(2);

        // Both Overview strip and Sidebar shortcut appear cleanly.
        assert!(h.query_by_label("Easy Anti-Cheat Linux v2 ready").is_some());
        assert!(h.query_by_label("EAC mode").is_some());
        h.get_by_role_and_label(Role::Button, "Reboot into EAC")
            .click();
        h.run_steps(2);

        // 1-step confirmation dialog opens before touching BootNext.
        assert!(h.query_by_label("Reboot into EAC Gaming Mode?").is_some());
        assert!(h.state().pending_confirm_eac_boot);
    }

    #[test]
    fn eac_quick_action_detects_already_running_eac_kernel() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        stage_eac(&mut app, Some("7.3.7-3-cachyos-eac"), true);
        app.model.facts.kernel = Some("7.3.7-3-cachyos-eac".to_owned());

        let state = app.eac_quick_action_state().expect("EAC active");
        assert!(state.running_eac);

        let mut h = Harness::builder()
            .with_size(vec2(1180.0, 740.0))
            .build_eframe(move |_| app);
        h.run_steps(2);

        assert!(h.query_by_label("EAC Gaming Mode active").is_some());
        assert!(
            h.query_by_role_and_label(Role::Button, "Reboot into EAC")
                .is_some(),
            "Users already on EAC kernel must still be able to reboot straight back into EAC in 1 reboot"
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Return to normal boot")
                .is_some()
        );
        assert!(h.query_by_label("EAC active").is_some());

        // Clicking Reboot into EAC while already on EAC arms one-time BootNext.
        h.get_by_role_and_label(Role::Button, "Reboot into EAC")
            .click();
        h.run_steps(2);
        assert!(h.state().pending_confirm_eac_boot);
        assert!(!h.state().pending_confirm_reboot);
    }

    #[test]
    fn sidebar_splits_tools_under_power_tools_and_doctor_under_bottom() {
        assert!(Page::POWER.contains(&Page::Tools));
        assert!(Page::Tools.power_tool());
        assert!(Page::BOTTOM.contains(&Page::Doctor));
        assert!(!Page::Doctor.power_tool());

        let app = App::new(I18n::new("en"), Model::captured());
        let mut h = Harness::builder()
            .with_size(vec2(1180.0, 820.0))
            .build_eframe(move |_| app);
        h.run_steps(2);

        // Clicking Tools opens the 12-card System Tools Hub including Printers.
        h.get_by_role_and_label(Role::Button, "Tools").click();
        h.run_steps(2);
        assert_eq!(h.state().page, Page::Tools);
        assert_eq!(h.state().doctor_tab, DoctorTab::Overview);
        assert!(h.query_by_role_and_label(Role::Link, "Printers").is_some());
        assert!(
            h.query_by_role_and_label(Role::Link, "Bootloader")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Link, "Disks & Mounts")
                .is_some()
        );

        // Clicking Printers opens the Printers view with All tools back button.
        h.get_by_role_and_label(Role::Link, "Printers").click();
        h.run_steps(2);
        assert_eq!(h.state().doctor_tab, DoctorTab::Printers);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_some()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Scan printers")
                .is_some()
        );

        // Clicking Doctor in bottom sidebar opens pure RustGuard Health directly.
        h.get_by_role_and_label(Role::Button, "Doctor").click();
        h.run_steps(2);
        assert_eq!(h.state().page, Page::Doctor);
        assert!(
            h.query_by_role_and_label(Role::Button, "All tools")
                .is_none()
        );
        assert!(
            h.query_by_role_and_label(Role::Button, "Ask agent")
                .is_some()
        );
    }

    #[test]
    fn live_mode_clears_sample_held_judgements_and_evaluates_real_kept_back() {
        use debian_update_core::runner::{Cmd, Output};
        use debian_update_core::testkit::TempDir;
        use std::io;

        struct EmptyLiveRunner;
        impl debian_update_core::runner::CommandRunner for EmptyLiveRunner {
            fn run(&self, _cmd: &Cmd) -> io::Result<Output> {
                Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                })
            }
        }

        let tmp = TempDir::new("live-held-clear").expect("tmp");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/etc")).expect("mkdir etc");
        std::fs::write(
            root.path("/etc/os-release"),
            "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nVERSION_CODENAME=forky\n",
        )
        .expect("os-release");

        let app = App::new_live_with(
            root,
            &EmptyLiveRunner,
            None,
            Some(tmp.path().to_path_buf()),
            None,
            "tester".to_owned(),
        );
        assert!(
            app.held_judgements.is_empty(),
            "live mode must never retain sample held_judgements (gimp / mesa-vulkan-drivers): {:?}",
            app.held_judgements
        );
    }

    #[test]
    fn model_ready_clears_live_loading_while_held_judging_continues_independently() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        app.live_loading = true;
        app.held_judging = true;
        let (tx, rx) = mpsc::channel();
        app.live_load_rx = Some(rx);

        let mut model = Model::captured();
        if let Ok(sim) = &mut model.apt {
            sim.kept_back = vec!["libabsl20260526".to_owned()];
        }
        tx.send(LiveLoadUpdate::ModelReady(Box::new(model)))
            .expect("send ModelReady");

        let ctx = egui::Context::default();
        app.poll_live_load(&ctx);
        assert!(
            !app.live_loading,
            "Overview/Updates must leave Checking state as soon as ModelReady arrives"
        );
        assert!(
            app.held_judging,
            "Held-back package RustGuard judging must stay active until HeldJudgementsFinished"
        );

        tx.send(LiveLoadUpdate::HeldJudgementsFinished)
            .expect("send HeldJudgementsFinished");
        app.poll_live_load(&ctx);
        assert!(!app.held_judging);
    }

    #[test]
    fn live_mode_clears_sample_curated_and_apt_versions_before_stage1() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        assert!(app.curated_desktop.is_some());
        assert!(!app.installed_apt_versions.is_empty());
        assert!(!app.tx_history.is_empty());

        app.clear_sample_data_for_live();
        assert!(app.curated_desktop.is_none());
        assert!(app.curated_gaming_apps.is_empty());
        assert!(app.installed_apt_versions.is_empty());
        assert!(app.held_judgements.is_empty());
        assert!(app.tx_history.is_empty());
        assert!(app.appimages.is_empty());
    }

    #[test]
    fn sidebar_wordmark_switches_and_clamps_wide_distros_without_clipping() {
        let mut app = App::new(I18n::new("en"), Model::captured());
        app.set_distro_kind(DistroKind::UbuntuCinnamon);
        app.unified_extras
            .curated_app_updates
            .push(crate::actions::CuratedAppUpdateInfo {
                id: "heroic".to_owned(),
                display_name: "Heroic Games Launcher".to_owned(),
                installed_version: "2.15.0".to_owned(),
                available_version: "2.16.0".to_owned(),
            });
        let mut h = Harness::builder()
            .with_size(vec2(1080.0, 740.0))
            .build_eframe(move |_| app);
        h.run_steps(2);
        assert!(
            h.query_by_role_and_label(Role::Image, "CinnamonUpdate")
                .is_some(),
            "wide wordmark accessible label must match CinnamonUpdate"
        );
    }
}
