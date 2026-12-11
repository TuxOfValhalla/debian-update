//! Read-only live data loader over `debian-update-core`.
//!
//! Assembles ready-to-bind models for the GUI pages without ever requiring root privileges,
//! modifying files, or panicking when optional tools (`deb-get`, `systemctl`, `extrepo`,
//! `modinfo`) or state directories (`~/.local/share`, `/var/lib/debian-update`) are absent.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use debian_update_core::amd;
use debian_update_core::appimage::{self, DiscoveredAppImage, FuseStatus};
use debian_update_core::apt;
use debian_update_core::bootverify::{self, DualLoaderVerdict, LimineTriadInput, TriadReport};
use debian_update_core::cachyos::{self, CpuLevel, KernelKind};
use debian_update_core::conffiles::{self, ConffileScan, DiffPreview};
use debian_update_core::curated::{self, GpuProfile};
use debian_update_core::curated_apps::{self, CuratedAppView, DmemCgroupProbe};
use debian_update_core::disks::{self, PartitionStatus, ProtectionReason, Transport};
use debian_update_core::distro::DistroProfile;
use debian_update_core::doctor::{self, DoctorContext, DoctorReport};
use debian_update_core::dpkg;
use debian_update_core::eac;
use debian_update_core::extrepo::{self, DebGetPackage, ExtrepoEntry};
use debian_update_core::firmware::{self, LogAccess};
use debian_update_core::flatpak::{self, FlatpakError};
use debian_update_core::gates;
use debian_update_core::grub;
use debian_update_core::held::{self, JudgeInputs, Judgement};
use debian_update_core::kernel::{self, KernelRelease};
use debian_update_core::limine::{self, Enrollment, EspProbe, SignerMode};
use debian_update_core::mok;
use debian_update_core::multilib::{self, GpuMultilibKind, MultilibReport};
use debian_update_core::noctalia_sync;
use debian_update_core::nvidia::{
    self, KernelDkmsObservation, ModuleSource, NvidiaOneClickInput, PciNvidiaGpu,
};
use debian_update_core::preflight;
use debian_update_core::printers::{self, PrintersReport};
use debian_update_core::reboot;
use debian_update_core::refind;
use debian_update_core::runner::{Cmd, CommandRunner};
use debian_update_core::sdboot;
use debian_update_core::secureboot::{self, MokState, SecureBoot};
use debian_update_core::snapshots::{self, SnapshotBackend, SnapshotType};
use debian_update_core::sources::{self, SourcesReport};
use debian_update_core::sysadmin::{self, FailedService, FirewallStatus, GroupMembership};
use debian_update_core::sysroot::SysRoot;
use debian_update_core::transitions::{self, ExcuseInfo, FeedResult, TransitionInfo};
use debian_update_core::tweaks::{self, TweakStatus};
use debian_update_core::txlog::{self, TransactionRecord};

use crate::pages::amd::AmdGraphicsViewModel;
use crate::pages::bootloader::{BootloaderOverviewModel, EacBootloaderStatus};
use crate::pages::curated::HyprlandDesktopOverview;
use crate::pages::disks::{DiskIdentifyAs, DiskPartitionView, DisksPageModel};
use crate::pages::firmware::{FirmwareLogAccess, FirmwarePageModel, MissingFirmwareItem};
use crate::pages::kernels::{KernelPageModel, SecureBootStatus};
use crate::pages::nvidia::{NvidiaFullModel, NvidiaPageModel};
use crate::pages::snapshots::{SnapshotRow, SnapshotsPageModel};
use crate::pages::software::{InstalledSoftwareItem, SoftwarePageModel};

/// Default maximum number of transaction history records loaded into the GUI.
const DEFAULT_TX_HISTORY_LIMIT: usize = 50;

/// Default state directory under `SysRoot` for transaction history when no override is passed.
const DEFAULT_TXLOG_STATE_DIR: &str = "/var/lib/debian-update";

/// Path to `modinfo` for read-only per-kernel NVIDIA module version queries.
const MODINFO_BIN: &str = "/usr/sbin/modinfo";

/// Timeout for read-only `modinfo` queries.
const MODINFO_TIMEOUT: Duration = Duration::from_secs(5);

/// Canonical configuration defaults path for Norse Limine on Debian.
const NORSE_LIMINE_DEFAULT_PATH: &str = "/etc/default/norse-limine";

/// Bounded read limit for `/etc/default/norse-limine`.
const MAX_LIMINE_DEFAULT_BYTES: u64 = 16 * 1024;

/// Bounded read limit for `/boot/efi/EFI/limine/limine.conf`.
const MAX_LIMINE_CONF_BYTES: u64 = 512 * 1024;

/// Bounded read limit for Limine EFI binary enrollment inspection.
const MAX_LIMINE_EFI_BYTES: u64 = 8 * 1024 * 1024;

/// Aggregated read-only page models loaded from `debian-update-core`.
#[derive(Debug, Clone)]
pub struct LiveData {
    /// System and desktop health report (Doctor -> Health).
    pub doctor: DoctorReport,
    /// APT software sources inspection report (Doctor -> Software Sources).
    pub sources: SourcesReport,
    /// Discovered `/etc` dpkg/ucf configuration artifacts (Doctor -> Configuration Files).
    pub conffiles: ConffileScan,
    /// Safe diff previews keyed by each conffile entry's logical artifact path.
    pub conffile_previews: BTreeMap<PathBuf, DiffPreview>,
    /// Inspection status of all built-in user and system tweaks.
    pub tweaks: Vec<TweakStatus>,
    /// Discovered AppImages under the user's home directory.
    pub appimages: Vec<DiscoveredAppImage>,
    /// FUSE availability and `libfuse2t64` advice for AppImages.
    pub appimage_fuse: FuseStatus,
    /// Enabled `extrepo` sources discovered under `/etc/apt/sources.list.d`.
    pub extrepos: Vec<ExtrepoEntry>,
    /// Installed `deb-get` packages, or empty when `deb-get` is unavailable.
    pub debget_pkgs: Vec<DebGetPackage>,
    /// Read-only NVIDIA hardware, 32-bit multiarch, and Holy Trinity coherence model.
    pub nvidia: NvidiaPageModel,
    /// Passively probed NVIDIA PCI GPU inventory (`probe_pci_gpus`).
    pub pci_nvidia_gpus: Vec<PciNvidiaGpu>,
    /// Full NVIDIA driver page model including RustGuard advice, DKMS matrix, and 1-click plan.
    pub nvidia_full: NvidiaFullModel,
    /// Read-only Kernels, CPU ISA tier, retention, boot-triad, and Secure Boot / MOK model.
    pub kernels: KernelPageModel,
    /// Passive x86-64 CPU ISA tier detected from `/proc/cpuinfo`.
    pub cpu_level: Option<CpuLevel>,
    /// Passive `BootVerify` triad verification reports keyed by kernel release string.
    pub boot_triads: BTreeMap<String, TriadReport>,
    /// Read-only Software & Flatpak (`--system`) environment summary.
    pub software: SoftwarePageModel,
    /// Read-only Hyprland + Noctalia v5 readiness and non-destructive user config deploy preview.
    pub curated_desktop: HyprlandDesktopOverview,
    /// Desktop-filtered curated gaming, GPU control, and VRAM-booster applications.
    pub curated_gaming_apps: Vec<CuratedAppView>,
    /// Passive kernel `dmem` cgroup and GPU driver readiness probe.
    pub dmem_probe: DmemCgroupProbe,
    /// Installed Debian APT packages (`name` and `name:i386` -> installed version).
    pub installed_apt_versions: BTreeMap<String, String>,
    /// Installed system-wide (`--system`) Flatpak application IDs.
    pub installed_flatpaks: BTreeSet<String>,
    /// Detected `/opt/norse-apps/<id>` private bundles (and `"davinci-resolve"` if `/opt/resolve/bin/resolve` exists).
    pub installed_opt_bundles: BTreeSet<String>,
    /// Read-only 32-bit (`i386`) multiarch readiness report (Doctor -> Multilib).
    pub multilib: MultilibReport,
    /// Read-only AMD graphics and optional ROCm view model (Doctor -> AMD Graphics).
    pub amd_graphics: AmdGraphicsViewModel,
    /// Read-only GRUB + Limine bootloader and Snapper overview model (Doctor -> Bootloader).
    pub bootloader: BootloaderOverviewModel,
    /// Read-only firewall status (ufw / nftables).
    pub firewall: FirewallStatus,
    /// Failed systemd services, or empty when `systemctl` is unavailable.
    pub failed_services: Vec<FailedService>,
    /// Hardware and administrator group memberships for the active user.
    pub hardware_groups: Vec<GroupMembership>,
    /// Recent transaction history records, newest first.
    pub tx_history: Vec<TransactionRecord>,
    /// Read-only Disks & Mounts view model (System -> Disks & Mounts).
    pub disks: DisksPageModel,
    /// Read-only Snapshots & History view model (System -> Snapshots & History).
    pub snapshots: SnapshotsPageModel,
    /// Read-only Missing Firmware scan model (System -> Missing Firmware).
    pub firmware: FirmwarePageModel,
    /// Read-only CUPS / Avahi printer stack, configured queues, and active jobs (Tools -> Printers).
    pub printers: PrintersReport,
    /// Live reboot / logout recommendation computed from kernel, NVIDIA driver, and `/run/reboot-required`.
    pub reboot_assessment: reboot::Assessment,
    /// Opt-in passwordless read-only diagnostic probe allowlist from `/etc/debian-update/readonly-probes.json`.
    pub readonly_probes_policy: debian_update_core::readonly_probes::ProbePolicyConfig,
    /// Detected distribution identity, base generation, init system, and host glibc ABI profile.
    pub distro_profile: DistroProfile,
}

/// Loads all read-only live page models through `root` and `runner`.
///
/// Never requires root privileges, never writes to disk, and degrades gracefully when optional
/// binaries or state directories are missing.
pub fn load_live_data(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    home: Option<&Path>,
    txlog_state_dir: Option<&Path>,
    username: &str,
) -> LiveData {
    let installed_pkgs = dpkg::installed(runner).unwrap_or_default();

    let doctor_ctx = DoctorContext {
        username: (!username.trim().is_empty()).then(|| username.trim().to_owned()),
        graphical_session: true,
    };
    let doctor = doctor::run(root, runner, &doctor_ctx);
    let sources = sources::inspect(root);
    let distro_profile = DistroProfile::detect_with_sources(root, Some(&sources));

    let conffiles = conffiles::scan_with_owners(root, runner);
    let mut conffile_previews = BTreeMap::new();
    for entry in &conffiles.entries {
        let preview = conffiles::diff_preview(root, entry);
        conffile_previews.insert(entry.artifact_path.clone(), preview);
    }

    let tweaks = tweaks::inspect_all_for_profile(root, home, &distro_profile);
    let appimages = home
        .map(|h| appimage::discover(root, h))
        .unwrap_or_default();
    let appimage_fuse = appimage::check_fuse(root, &installed_pkgs);

    let extrepos = extrepo::enabled_extrepos(root);
    let debget_pkgs = extrepo::inspect_debget(root, runner).unwrap_or_default();

    let nvidia = load_nvidia_model(root, runner, &installed_pkgs);
    let pci_nvidia_gpus = nvidia::probe_pci_gpus(root);
    let kernels = load_kernels_model(root, runner, &nvidia);
    let cpu_level = kernels.cpu_level;
    let boot_triads = kernels.boot_triads.clone();
    let nvidia_full = load_nvidia_full_model(
        root,
        runner,
        nvidia.clone(),
        &pci_nvidia_gpus,
        &kernels,
        &installed_pkgs,
    );
    let (software, installed_flatpaks) = load_software_model(root, runner, &installed_pkgs);
    let installed_apt_versions = collect_installed_apt_versions(&installed_pkgs);
    let installed_opt_bundles = collect_installed_opt_bundles(root);
    let curated_desktop = load_curated_desktop(root, home, &installed_pkgs, &nvidia, &distro_profile);
    let gpu_multilib_kind = detect_gpu_multilib_kind(root, &nvidia);
    let multilib = multilib::inspect_multilib(root, &installed_pkgs, gpu_multilib_kind, false);
    let readonly_probes_policy = debian_update_core::readonly_probes::load_from_root(root);
    let amd_graphics = load_amd_graphics_model(root, &installed_pkgs, &kernels, username);
    let mut bootloader = load_bootloader_model(root, runner, &installed_pkgs, &kernels);
    let (curated_gaming_apps, dmem_probe) =
        load_curated_gaming_apps(root, &installed_pkgs, &nvidia, &distro_profile);

    let mut firewall = sysadmin::inspect_firewall(root, runner);
    let failed_services = sysadmin::inspect_failed_services_for_root(root, runner).unwrap_or_default();
    let hardware_groups = sysadmin::inspect_hardware_groups(root, username);

    let default_txlog_dir = root.path(DEFAULT_TXLOG_STATE_DIR);
    let tx_dir = txlog_state_dir.unwrap_or(&default_txlog_dir);
    let tx_history = txlog::load_combined_history(root, tx_dir, DEFAULT_TX_HISTORY_LIMIT);
    let disks = load_disks_model(root, runner);
    let mut snapshots = load_snapshots_model(root, runner, &tx_history);
    let mut firmware = load_firmware_model(
        root,
        runner,
        &installed_pkgs,
        kernels.running.as_ref().map(|k| k.release.clone()),
    );
    // Keep startup instantaneous: inspect stack + configured queues + jobs without blocking on mDNS browse.
    let mut printers = printers::inspect_with_discovery(root, runner, false);
    if let Some(hist_path) = debian_update_core::printer_maint::default_history_path() {
        let hist = debian_update_core::printer_maint::load_history(&hist_path);
        printers.maintenance_log = hist.log;
    }

    // Optional passwordless read-only probe hydration (strictly opt-in; never invokes pkexec unless
    // the specific category is enabled in /etc/debian-update/readonly-probes.json).
    hydrate_with_readonly_probes(
        root,
        runner,
        &readonly_probes_policy,
        &mut bootloader,
        &mut firewall,
        &mut snapshots,
        &mut firmware,
    );

    let mut reboot_assessment = reboot::assess(&reboot::Inputs {
        root,
        runner,
        needrestart: None,
        upgraded: &[],
        running_modules_before: None,
    });
    // Also detect NVIDIA kernel-vs-userspace mismatch directly (e.g. after switching to CachyOS NVIDIA
    // before rebooting into the new kernel).
    if let (Some(loaded), Some(userspace)) = (
        nvidia.hardware.loaded_version.as_deref(),
        nvidia.trinity.userspace_version.as_deref(),
    ) && !loaded.is_empty()
        && !userspace.is_empty()
        && loaded != userspace
    {
        reboot_assessment.required = Some(true);
        reboot_assessment.signals.nvidia = Some(true);
        if !reboot_assessment.reasons.contains(&reboot::Reason::Driver) {
            reboot_assessment.reasons.push(reboot::Reason::Driver);
        }
        if reboot_assessment.driver_version.is_empty() {
            reboot_assessment.driver_version = userspace.to_owned();
        }
    }

    LiveData {
        doctor,
        sources,
        conffiles,
        conffile_previews,
        tweaks,
        appimages,
        appimage_fuse,
        extrepos,
        debget_pkgs,
        nvidia,
        pci_nvidia_gpus,
        nvidia_full,
        kernels,
        cpu_level,
        boot_triads,
        software,
        curated_desktop,
        curated_gaming_apps,
        dmem_probe,
        installed_apt_versions,
        installed_flatpaks,
        installed_opt_bundles,
        multilib,
        amd_graphics,
        bootloader,
        firewall,
        failed_services,
        hardware_groups,
        tx_history,
        disks,
        snapshots,
        firmware,
        printers,
        reboot_assessment,
        readonly_probes_policy,
        distro_profile,
    }
}

/// Evaluates kept-back APT packages using live read-only host queries (`dpkg`, `apt-mark showhold`,
/// `apt-cache policy`, `apt-get -s install`, and Debian transitions/excuses when applicable),
/// streaming each completed [`Judgement`] to `on_judgement` in package order.
///
/// Returns immediately without invoking `on_judgement` when `kept_back` is empty.
pub fn load_live_held_judgements_streaming<F>(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    home: Option<&Path>,
    kept_back: &[String],
    phased: &[String],
    mut on_judgement: F,
) where
    F: FnMut(Judgement),
{
    if kept_back.is_empty() {
        return;
    }

    let held_by_user = apt::held(runner).map(|pkgs| pkgs.into_iter().collect::<BTreeSet<String>>());
    let installed_pkgs = dpkg::installed(runner).unwrap_or_default();
    let binary_to_source = held::source_map(&installed_pkgs);
    let wanted_sources: BTreeSet<String> = kept_back
        .iter()
        .map(|pkg| {
            let bare = pkg.split(':').next().unwrap_or(pkg.as_str());
            binary_to_source
                .get(pkg)
                .or_else(|| binary_to_source.get(bare))
                .cloned()
                .unwrap_or_else(|| bare.to_owned())
        })
        .collect();

    let is_ubuntu_family = DistroProfile::detect(root).kind.is_ubuntu_family();
    let (transitions_feed, excuses_feed): (
        FeedResult<Vec<TransitionInfo>>,
        FeedResult<BTreeMap<String, ExcuseInfo>>,
    ) = if is_ubuntu_family {
        (FeedResult::Fresh(Vec::new()), FeedResult::Fresh(BTreeMap::new()))
    } else if let Some(cache_dir) = home.map(|h| h.join(".cache/debian-update/feeds")) {
        if std::fs::create_dir_all(&cache_dir).is_ok() {
            (
                transitions::fetch_transitions(runner, &cache_dir),
                transitions::fetch_excuses(runner, &cache_dir, &wanted_sources),
            )
        } else {
            (
                FeedResult::Unavailable("feed cache directory unavailable".to_owned()),
                FeedResult::Unavailable("feed cache directory unavailable".to_owned()),
            )
        }
    } else {
        (
            FeedResult::Unavailable("home directory unavailable for feed cache".to_owned()),
            FeedResult::Unavailable("home directory unavailable for feed cache".to_owned()),
        )
    };

    let phased_packages: BTreeSet<String> = phased.iter().cloned().collect();
    let inputs = JudgeInputs {
        held_by_user,
        binary_to_source,
        transitions: &transitions_feed,
        excuses: &excuses_feed,
        phased_packages,
        listbugs: None,
    };
    for pkg in kept_back {
        on_judgement(held::judge_one(runner, pkg, &inputs));
    }
}

/// Evaluates kept-back APT packages using live read-only host queries (`dpkg`, `apt-mark showhold`,
/// `apt-cache policy`, `apt-get -s install`, and Debian transitions/excuses when applicable).
///
/// Returns an empty `Vec` immediately when `kept_back` is empty, so live mode never displays
/// sample placeholder packages like `gimp` or `mesa-vulkan-drivers`.
pub fn load_live_held_judgements(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    home: Option<&Path>,
    kept_back: &[String],
    phased: &[String],
) -> Vec<Judgement> {
    let mut out = Vec::with_capacity(kept_back.len());
    load_live_held_judgements_streaming(root, runner, home, kept_back, phased, |j| {
        out.push(j);
    });
    out
}

fn run_readonly_probe_json(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    policy: &debian_update_core::readonly_probes::ProbePolicyConfig,
    cat: debian_update_core::readonly_probes::ProbeCategory,
) -> Option<serde_json::Value> {
    if !policy.is_enabled(cat)
        || !root
            .path(debian_update_core::readonly_probes::PROBE_BIN)
            .is_file()
        || !root
            .path(debian_update_core::readonly_probes::POLKIT_RULES_PATH)
            .is_file()
    {
        return None;
    }
    let cmd = Cmd::parsed("/usr/bin/pkexec")
        .args([debian_update_core::readonly_probes::PROBE_BIN, cat.as_str()])
        .timeout(std::time::Duration::from_secs(6));
    let out = runner.run(&cmd).ok()?;
    if !out.success() || out.timed_out {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

fn hydrate_with_readonly_probes(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    policy: &debian_update_core::readonly_probes::ProbePolicyConfig,
    bootloader: &mut BootloaderOverviewModel,
    firewall: &mut sysadmin::FirewallStatus,
    snapshots: &mut SnapshotsPageModel,
    firmware: &mut FirmwarePageModel,
) {
    use debian_update_core::readonly_probes::ProbeCategory;

    if (matches!(bootloader.esp, EspProbe::CannotLook(_)) || bootloader.grub_entry_count == 0)
        && let Some(val) = run_readonly_probe_json(root, runner, policy, ProbeCategory::BootloaderEsp)
    {
        if let Some(esp_obj) = val.get("esp").and_then(|v| v.as_object())
            && esp_obj.get("status").and_then(|v| v.as_str()) == Some("present")
        {
            let mount_point = PathBuf::from(
                esp_obj
                    .get("mount_point")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/boot/efi"),
            );
            let device = esp_obj
                .get("device")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let fs_type = esp_obj
                .get("fs_type")
                .and_then(|v| v.as_str())
                .unwrap_or("vfat")
                .to_owned();
            let total_mb = esp_obj.get("total_mb").and_then(|v| v.as_u64());
            let free_mb = esp_obj.get("free_mb").and_then(|v| v.as_u64());
            let capacity_tier = total_mb.map(limine::classify_esp_capacity);
            bootloader.esp_total_mb = total_mb;
            bootloader.esp_free_mb = free_mb;
            bootloader.esp = EspProbe::Present(limine::EspInfo {
                mount_point,
                device,
                fs_type,
                total_mb,
                free_mb,
                capacity_tier,
            });
        }
        if let Some(dep) = val.get("limine_deployed").and_then(|v| v.as_bool()) {
            bootloader.limine_deployed = dep;
        }
        if let Some(arr) = val.get("shadowing_menus").and_then(|v| v.as_array()) {
            bootloader.shadowing_menus = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect();
        }
        if let Some(gp) = val.get("grub_present").and_then(|v| v.as_bool()) {
            bootloader.grub_present = gp;
        }
        if let Some(gc) = val.get("grub_entry_count").and_then(|v| v.as_u64()) {
            bootloader.grub_entry_count = gc as usize;
        }
        if let Some(sd_obj) = val.get("sdboot").and_then(|v| v.as_object()) {
            if let Some(dep) = sd_obj.get("deployed").and_then(|v| v.as_bool()) {
                bootloader.sdboot_deployed = dep;
            }
            if let Some(act) = sd_obj.get("active").and_then(|v| v.as_bool()) {
                bootloader.sdboot_active = act;
            }
            if let Some(prof_str) = sd_obj.get("profile").and_then(|v| v.as_str())
                && let Some(prof) = sdboot::SdBootProfile::parse(prof_str)
            {
                bootloader.sdboot_profile = prof;
            }
            if let Some(cnt) = sd_obj.get("entry_count").and_then(|v| v.as_u64()) {
                bootloader.sdboot_entry_count = cnt as usize;
            }
            if let Some(lc) = sd_obj.get("loader_conf_present").and_then(|v| v.as_bool()) {
                bootloader.sdboot_loader_conf_present = lc;
            }
        }
        if let Some(rf_obj) = val.get("refind").and_then(|v| v.as_object()) {
            if let Some(dep) = rf_obj.get("deployed").and_then(|v| v.as_bool()) {
                bootloader.refind_deployed = dep;
            }
            if let Some(act) = rf_obj.get("active").and_then(|v| v.as_bool()) {
                bootloader.refind_active = act;
            }
            if let Some(btrfs) = rf_obj.get("btrfs_driver").and_then(|v| v.as_bool()) {
                bootloader.refind_btrfs_driver = btrfs;
            }
            if let Some(eac_hid) = rf_obj.get("eac_hidden").and_then(|v| v.as_bool()) {
                bootloader.refind_eac_hidden = eac_hid;
            }
            if let Some(chk) = rf_obj.get("check_ok").and_then(|v| v.as_bool()) {
                bootloader.refind_signed_ok = Some(chk);
            }
        }
    }

    if let Some(val) = run_readonly_probe_json(root, runner, policy, ProbeCategory::Firewall) {
        if let Some(b) = val.get("backend").and_then(|v| v.as_str()) {
            firewall.backend = match b {
                "ufw" => sysadmin::FirewallBackend::Ufw,
                "nftables" => sysadmin::FirewallBackend::Nftables,
                _ => sysadmin::FirewallBackend::NoneDetected,
            };
        }
        if let Some(a) = val.get("active").and_then(|v| v.as_bool()) {
            firewall.active = a;
        }
        if let Some(s) = val.get("ssh_detected").and_then(|v| v.as_bool()) {
            firewall.ssh_detected = s;
        }
        if let Some(u) = val.get("unmanaged_rules_present").and_then(|v| v.as_bool()) {
            firewall.unmanaged_rules_present = u;
        }
        if let Some(d) = val.get("detail").and_then(|v| v.as_str()) {
            firewall.detail = d.to_owned();
        }
    }

    if snapshots.snapshots.is_empty()
        && let Some(val) = run_readonly_probe_json(root, runner, policy, ProbeCategory::Snapshots)
        && val.get("backend").and_then(|v| v.as_str()) == Some("available")
    {
        snapshots.status_note = None;
        if let Some(cfg_ok) = val
            .get("snapper_root_config_present")
            .and_then(|v| v.as_bool())
        {
            snapshots.snapper_configured = cfg_ok;
        }
        if let Some(arr) = val.get("snapshots").and_then(|v| v.as_array()) {
            snapshots.snapshots = arr
                .iter()
                .filter_map(|item| {
                    let obj = item.as_object()?;
                    Some(SnapshotRow {
                        number: obj.get("number")?.as_u64()? as u32,
                        kind: obj
                            .get("kind")
                            .and_then(|v| v.as_str())
                            .unwrap_or("single")
                            .to_ascii_lowercase(),
                        date: obj
                            .get("date")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        description: obj
                            .get("description")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        cleanup: obj
                            .get("cleanup")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned),
                    })
                })
                .collect();
        }
    }

    if matches!(firmware.log_access, FirmwareLogAccess::PermissionDenied { .. })
        && let Some(val) = run_readonly_probe_json(root, runner, policy, ProbeCategory::KernelLogs)
        && val.get("log_access").and_then(|v| v.as_str()) == Some("ok")
    {
        firmware.log_access = FirmwareLogAccess::Readable;
        if let Some(arr) = val.get("missing").and_then(|v| v.as_array()) {
            firmware.missing = arr
                .iter()
                .filter_map(|item| {
                    let obj = item.as_object()?;
                    let blob = obj.get("blob")?.as_str()?.to_owned();
                    let pkg = obj
                        .get("recommended_package")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    let installed = obj
                        .get("package_installed")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    Some(MissingFirmwareItem {
                        driver: infer_firmware_driver(&blob),
                        firmware_path: blob,
                        suggested_package: (!installed).then_some(pkg).flatten(),
                        log_line: None,
                    })
                })
                .collect();
        }
    }

    if let Some(eac) = bootloader.eac.as_mut()
        && let Some(val) =
            run_readonly_probe_json(root, runner, policy, ProbeCategory::SecurebootEac)
    {
        if let Some(staged) = val.get("eac_boot_entry_staged").and_then(|v| v.as_bool()) {
            eac.eac_boot_entry_staged = staged;
        }
        if let Some(risk) = val.get("windows_bitlocker_risk").and_then(|v| v.as_bool())
            && risk
        {
            eac.recovery_key_risk = true;
        }
    }
}

fn load_kernels_model(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    nvidia: &NvidiaPageModel,
) -> KernelPageModel {
    let running = kernel::running(root);
    let installed = kernel::installed(root).unwrap_or_default();
    let cpu_level = cachyos::detect_cpu_level(root).ok();
    let (boot_free_bytes, boot_total_bytes) = probe_boot_space(runner);

    let sb = secureboot::secure_boot(root);
    let keypair = secureboot::discover_keypair(root);
    let running_eac = running
        .as_ref()
        .is_some_and(|k| eac::is_eac_kernel_release(&k.release));
    // Easy Anti-Cheat Linux v2 boots directly via CachyOS-signed systemd-boot + UEFI db (never
    // Debian shim/MOK). Whitelist EAC sessions from local MOK checks so neither Kernels nor
    // NVIDIA flags a bogus "MOK missing" enrollment banner while on the EAC kernel.
    let mok_state = if running_eac {
        MokState::NotNeeded
    } else {
        secureboot::mok_state(root, runner, sb, keypair.as_ref())
    };
    let enrolled_cns = secureboot::list_enrolled(runner, sb);

    let dkms_modules = mok::scan_dkms_modules(root, runner, enrolled_cns.as_ref());
    let unsigned_dkms: Vec<String> = dkms_modules
        .iter()
        .filter(|m| m.needs_signing())
        .map(|m| {
            m.path()
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_owned)
                .unwrap_or_else(|| m.path().display().to_string())
        })
        .collect();

    let pem_cert = if sb == SecureBoot::Enabled {
        keypair
            .as_ref()
            .and_then(|kp| secureboot::resolve_pem_cert(root, kp).ok())
            .filter(|keys| keys.pem_exists)
            .map(|keys| keys.cert_pem)
    } else {
        None
    };

    let grub_audit = grub::audit_boot(root);
    let grub_audit_ref = (!grub_audit.entries.is_empty()).then_some(&grub_audit);

    let mut boot_triads = BTreeMap::new();
    let mut releases: Vec<&str> = installed.iter().map(|k| k.release.as_str()).collect();
    if let Some(ref run) = running
        && !releases.contains(&run.release.as_str())
    {
        releases.push(run.release.as_str());
    }
    for rel in releases {
        let sb_sig = if eac::is_eac_kernel_release(rel) {
            None
        } else {
            pem_cert
                .as_deref()
                .map(|cert| bootverify::verify_kernel_signature(root, runner, rel, cert))
        };
        let report = bootverify::verify_kernel_triad(
            root,
            rel,
            grub_audit_ref,
            Some(&nvidia.trinity),
            sb_sig.as_ref(),
        );
        boot_triads.insert(rel.to_owned(), report);
    }

    let retention = running.as_ref().map(|run| {
        cachyos::plan_retention_verified(run, &installed, &boot_triads, &BTreeSet::new())
    });

    let has_cachyos = installed
        .iter()
        .chain(running.iter())
        .any(|k| matches!(cachyos::classify_kernel(k), KernelKind::CachyOs(_)));
    let has_dkms = !dkms_modules.is_empty();
    let grub_cfg = grub::read_config(root);
    let lockdown_risk = Some(secureboot::check_cachyos_lockdown_risk(
        &grub_cfg,
        has_cachyos,
        has_dkms,
    ));
    let deckify_supported = cachyos::is_deckify_supported_handheld(root);

    KernelPageModel {
        running,
        installed,
        boot_free_bytes,
        boot_total_bytes,
        nvidia_loaded: nvidia.hardware.loaded_version.clone(),
        nvidia_installed: nvidia.trinity.userspace_version.clone(),
        secureboot: Some(SecureBootStatus {
            secure_boot: sb,
            mok_state,
            keypair,
        }),
        unsigned_dkms,
        cpu_level,
        boot_triads,
        retention,
        lockdown_risk,
        eac: None,
        deckify_supported,
    }
}

fn probe_boot_space(runner: &dyn CommandRunner) -> (Option<u64>, Option<u64>) {
    let cmd = Cmd::parsed(preflight::DF)
        .args(["-B1", "--output=avail,size", "/boot"])
        .timeout(MODINFO_TIMEOUT);
    let Ok(out) = runner.run(&cmd) else {
        return (None, None);
    };
    if out.timed_out || !out.success() {
        return (None, None);
    }
    parse_df_avail_size(&out.stdout_text())
}

fn parse_df_avail_size(text: &str) -> (Option<u64>, Option<u64>) {
    for line in text.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(avail), Some(total)) = (fields.next(), fields.next()) else {
            continue;
        };
        if let (Ok(free), Ok(size)) = (avail.parse::<u64>(), total.parse::<u64>()) {
            return (Some(free), Some(size));
        }
    }
    (None, None)
}

fn load_nvidia_model(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    installed_pkgs: &[dpkg::Package],
) -> NvidiaPageModel {
    let hardware = nvidia::probe_hardware(root);
    let multiarch = nvidia::check_i386_readiness(runner, installed_pkgs).ok();
    let userspace_version = detect_nvidia_userspace_version(installed_pkgs);
    let kernels = kernel::installed(root).unwrap_or_default();

    let mut cachyos_prebuilt = BTreeMap::new();
    let mut dkms_built = BTreeMap::new();

    if hardware.pci_gpu_present || hardware.loaded_version.is_some() || userspace_version.is_some()
    {
        for k in &kernels {
            if let Some((ver, is_prebuilt_cachyos)) = probe_kernel_nvidia_module(runner, k) {
                if is_prebuilt_cachyos {
                    cachyos_prebuilt.insert(k.release.clone(), ver);
                } else {
                    dkms_built.insert(k.release.clone(), ver);
                }
            }
        }
    }

    let trinity = nvidia::assess_trinity(
        &hardware,
        userspace_version.as_deref(),
        &kernels,
        &cachyos_prebuilt,
        &dkms_built,
    );

    NvidiaPageModel {
        hardware,
        multiarch,
        trinity,
    }
}

fn detect_nvidia_userspace_version(installed_pkgs: &[dpkg::Package]) -> Option<String> {
    nvidia::detect_nvidia_userspace_version(installed_pkgs)
}

#[cfg(test)]
fn upstream_deb_version(deb_version: &str) -> Option<String> {
    let trimmed = deb_version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let no_epoch = trimmed
        .split_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let upstream = no_epoch
        .rsplit_once('-')
        .map(|(head, _)| head)
        .unwrap_or(no_epoch)
        .trim();
    (!upstream.is_empty()).then(|| upstream.to_owned())
}

fn probe_kernel_nvidia_module(
    runner: &dyn CommandRunner,
    kernel: &KernelRelease,
) -> Option<(String, bool)> {
    let cmd = Cmd::parsed(MODINFO_BIN)
        .args(["-k", &kernel.release, "-F", "version", "nvidia"])
        .timeout(MODINFO_TIMEOUT);
    let out = runner.run(&cmd).ok()?;
    if out.timed_out || !out.success() {
        return None;
    }
    let version = out
        .stdout_text()
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?
        .to_owned();

    let is_cachyos = kernel.flavor.to_ascii_lowercase().contains("cachyos")
        || kernel.release.to_ascii_lowercase().contains("cachyos");

    let is_prebuilt_cachyos = if is_cachyos {
        let path_cmd = Cmd::parsed(MODINFO_BIN)
            .args(["-k", &kernel.release, "-n", "nvidia"])
            .timeout(MODINFO_TIMEOUT);
        match runner.run(&path_cmd) {
            Ok(p_out) if !p_out.timed_out && p_out.success() => {
                !p_out.stdout_text().to_ascii_lowercase().contains("/dkms/")
            }
            _ => false,
        }
    } else {
        false
    };

    Some((version, is_prebuilt_cachyos))
}

fn load_software_model(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    installed_pkgs: &[dpkg::Package],
) -> (SoftwarePageModel, BTreeSet<String>) {
    let debian_installed_count = installed_pkgs.iter().filter(|p| p.is_installed()).count();
    let (flatpak_available, installed_flatpak_items, installed_flatpaks) =
        match flatpak::list_installed(runner) {
            Ok(entries) => {
                let mut ids = BTreeSet::new();
                let mut items: Vec<InstalledSoftwareItem> = entries
                    .into_iter()
                    .map(|e| {
                        let name = e
                            .application
                            .rsplit('.')
                            .next()
                            .filter(|s| !s.is_empty())
                            .unwrap_or(&e.application)
                            .to_owned();
                        ids.insert(e.application.clone());
                        InstalledSoftwareItem {
                            id: e.application,
                            name,
                            version: e.branch,
                            origin: e.origin,
                        }
                    })
                    .collect();
                items.sort_by(|a, b| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                        .then_with(|| a.id.cmp(&b.id))
                });
                (true, items, ids)
            }
            Err(FlatpakError::NotInstalled) => (false, Vec::new(), BTreeSet::new()),
            Err(_) => (
                root.path(flatpak::FLATPAK).exists(),
                Vec::new(),
                BTreeSet::new(),
            ),
        };

    let manual_set = apt::manual_packages(runner).unwrap_or_default();
    let mut seen_apt = BTreeSet::new();
    let mut installed_apt_apps: Vec<InstalledSoftwareItem> = installed_pkgs
        .iter()
        .filter(|p| p.is_installed() && manual_set.contains(&p.name))
        .filter(|p| seen_apt.insert(p.name.clone()))
        .map(|p| InstalledSoftwareItem {
            id: p.name.clone(),
            name: p.name.clone(),
            version: p.version.clone(),
            origin: "APT".to_owned(),
        })
        .collect();
    installed_apt_apps.sort_by(|a, b| a.id.cmp(&b.id));

    let model = SoftwarePageModel {
        debian_installed_count,
        flatpak_system_count: installed_flatpaks.len(),
        flatpak_available,
        installed_flatpaks: installed_flatpak_items,
        installed_apt_apps,
    };
    (model, installed_flatpaks)
}

fn collect_installed_apt_versions(installed_pkgs: &[dpkg::Package]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pkg in installed_pkgs {
        if !pkg.is_installed() {
            continue;
        }
        if pkg.arch == "i386" {
            map.insert(format!("{}:i386", pkg.name), pkg.version.clone());
        } else {
            map.insert(pkg.name.clone(), pkg.version.clone());
        }
    }
    map
}

fn collect_installed_opt_bundles(root: &SysRoot) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for spec in curated_apps::curated_gaming_apps() {
        if let Some(prefix) = spec.private_opt_prefix
            && root.path(prefix).is_dir()
        {
            found.insert(spec.id.to_owned());
        }
    }
    if root.path("/opt/resolve/bin/resolve").is_file() {
        found.insert("davinci-resolve".to_owned());
    }
    found
}

fn load_nvidia_full_model(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    base: NvidiaPageModel,
    pci_gpus: &[PciNvidiaGpu],
    kernels: &KernelPageModel,
    installed_pkgs: &[dpkg::Package],
) -> NvidiaFullModel {
    let advice = nvidia::advise_driver_for_hardware(pci_gpus);
    let driver_version = base
        .trinity
        .userspace_version
        .clone()
        .or_else(|| base.hardware.loaded_version.clone());

    let obs: Vec<KernelDkmsObservation> = kernels
        .installed
        .iter()
        .map(|k| {
            let is_cachyos = matches!(cachyos::classify_kernel(k), KernelKind::CachyOs(_));
            let headers_present = root
                .path(format!("/lib/modules/{}/build", k.release))
                .exists()
                || root
                    .path(format!("/usr/src/linux-headers-{}", k.release))
                    .exists();
            let entry = base
                .trinity
                .per_kernel
                .iter()
                .find(|p| p.kernel_release == k.release);
            let prebuilt_module_version = entry
                .filter(|p| p.required_source == ModuleSource::CachyOsPrebuilt && p.module_present)
                .and_then(|p| p.module_version.clone());
            let dkms_built_version = entry
                .filter(|p| p.required_source == ModuleSource::Dkms && p.module_present)
                .and_then(|p| p.module_version.clone());
            KernelDkmsObservation {
                kernel: k.clone(),
                headers_present,
                prebuilt_module_version,
                cachyos_ships_prebuilt: is_cachyos,
                dkms_built_version,
            }
        })
        .collect();

    let dkms_matrix = driver_version
        .as_deref()
        .and_then(|ver| nvidia::plan_dkms_kernel_matrix(ver, &obs).ok());

    let one_click = if !pci_gpus.is_empty() || base.hardware.pci_gpu_present {
        let (sb, mok_state, mok_keypair) = match &kernels.secureboot {
            Some(status) => (status.secure_boot, status.mok_state, status.keypair.clone()),
            None => (SecureBoot::Unknown, MokState::Missing, None),
        };
        let dkms_available = root.path("/usr/sbin/dkms").exists()
            || installed_pkgs
                .iter()
                .any(|p| p.is_installed() && p.name == "dkms");
        let include_i386 = base.multiarch.as_ref().is_none_or(|m| m.i386_enabled);
        let plan_version = driver_version.unwrap_or_else(|| "pending-mirror-fetch".to_owned());
        let enrolled_cns = secureboot::list_enrolled(runner, sb);
        Some(nvidia::plan_nvidia_one_click_flow(
            root,
            runner,
            &NvidiaOneClickInput {
                hardware: base.hardware.clone(),
                pci_gpus: pci_gpus.to_vec(),
                cpu_level: kernels.cpu_level.unwrap_or(CpuLevel::Baseline),
                driver_version: plan_version,
                kernels: obs,
                include_i386,
                allow_legacy_470xx: false,
                secure_boot: sb,
                mok_state,
                mok_keypair,
                dkms_available,
                enrolled_mok_cns: enrolled_cns,
                manifest_path: PathBuf::from("/var/cache/debian-update/nvidia-bundle.json"),
                manifest_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_owned(),
            },
        ))
    } else {
        None
    };

    NvidiaFullModel {
        base,
        advice,
        dkms_matrix,
        one_click,
    }
}

fn detect_gpu_profile(root: &SysRoot, nvidia: &NvidiaPageModel) -> GpuProfile {
    let mut has_amd = false;
    let mut has_intel = false;
    let mut has_nvidia = nvidia.hardware.pci_gpu_present;

    if let Ok(entries) = std::fs::read_dir(root.path("/sys/bus/pci/devices")) {
        for entry in entries.flatten() {
            let class_hex = std::fs::read_to_string(entry.path().join("class"))
                .ok()
                .unwrap_or_default();
            let class_trimmed = class_hex.trim();
            if !class_trimmed.starts_with("0x03") {
                continue;
            }
            let vendor = std::fs::read_to_string(entry.path().join("vendor"))
                .ok()
                .unwrap_or_default();
            match vendor.trim().to_ascii_lowercase().as_str() {
                "0x10de" => has_nvidia = true,
                "0x1002" => has_amd = true,
                "0x8086" => has_intel = true,
                _ => {}
            }
        }
    }

    if has_nvidia && (has_intel || has_amd) {
        GpuProfile::HybridNvidia {
            igpu_by_path: "/dev/dri/by-path/pci-0000:00:02.0-card".to_owned(),
            dgpu_by_path: "/dev/dri/by-path/pci-0000:01:00.0-card".to_owned(),
        }
    } else if has_nvidia {
        GpuProfile::SingleNvidia
    } else if has_amd {
        GpuProfile::Amd
    } else {
        GpuProfile::Intel
    }
}

fn detect_gpu_multilib_kind(root: &SysRoot, nvidia: &NvidiaPageModel) -> GpuMultilibKind {
    if nvidia.hardware.pci_gpu_present || nvidia.hardware.loaded_version.is_some() {
        return GpuMultilibKind::Nvidia;
    }
    let mut has_amd_or_intel = false;
    if let Ok(entries) = std::fs::read_dir(root.path("/sys/bus/pci/devices")) {
        for entry in entries.flatten() {
            let class_hex = std::fs::read_to_string(entry.path().join("class"))
                .ok()
                .unwrap_or_default();
            if !class_hex.trim().starts_with("0x03") {
                continue;
            }
            let vendor = std::fs::read_to_string(entry.path().join("vendor"))
                .ok()
                .unwrap_or_default();
            match vendor.trim().to_ascii_lowercase().as_str() {
                "0x10de" => return GpuMultilibKind::Nvidia,
                "0x1002" | "0x8086" => has_amd_or_intel = true,
                _ => {}
            }
        }
    }
    if has_amd_or_intel {
        GpuMultilibKind::AmdOrIntel
    } else {
        GpuMultilibKind::Unknown
    }
}

fn load_curated_gaming_apps(
    root: &SysRoot,
    installed_pkgs: &[dpkg::Package],
    nvidia: &NvidiaPageModel,
    profile: &DistroProfile,
) -> (Vec<CuratedAppView>, DmemCgroupProbe) {
    let xdg_current = std::env::var("XDG_CURRENT_DESKTOP").ok();
    let desktop_session = std::env::var("DESKTOP_SESSION").ok();
    let desktops = curated_apps::detect_desktop_environments(
        xdg_current.as_deref(),
        desktop_session.as_deref(),
        installed_pkgs,
    );

    let (driver_name, driver_version, nvidia_open) =
        if nvidia.hardware.pci_gpu_present || nvidia.hardware.loaded_version.is_some() {
            let ver = nvidia
                .hardware
                .loaded_version
                .as_deref()
                .or(nvidia.trinity.userspace_version.as_deref());
            let open_pkg = installed_pkgs.iter().any(|p| {
                p.is_installed()
                    && (p.name == "nvidia-open"
                        || p.name == "nvidia-kernel-open-dkms"
                        || p.name.starts_with("nvidia-open-")
                        || p.name.contains("nvidia-open"))
            });
            let closed_pkg = installed_pkgs.iter().any(|p| {
                p.is_installed() && (p.name == "nvidia-kernel-dkms" || p.name == "nvidia-driver")
            });
            let open_flag = if open_pkg {
                Some(true)
            } else if closed_pkg {
                Some(false)
            } else {
                None
            };
            (Some("nvidia"), ver, open_flag)
        } else {
            let mut has_amd = false;
            let mut has_intel = false;
            if let Ok(entries) = std::fs::read_dir(root.path("/sys/bus/pci/devices")) {
                for entry in entries.flatten() {
                    let class_hex = std::fs::read_to_string(entry.path().join("class"))
                        .ok()
                        .unwrap_or_default();
                    if !class_hex.trim().starts_with("0x03") {
                        continue;
                    }
                    let vendor = std::fs::read_to_string(entry.path().join("vendor"))
                        .ok()
                        .unwrap_or_default();
                    match vendor.trim().to_ascii_lowercase().as_str() {
                        "0x1002" => has_amd = true,
                        "0x8086" => has_intel = true,
                        _ => {}
                    }
                }
            }
            if has_amd {
                (Some("amdgpu"), None, None)
            } else if has_intel {
                if root.path("/sys/module/xe").exists() {
                    (Some("xe"), None, None)
                } else {
                    (Some("i915"), None, None)
                }
            } else {
                (None, None, None)
            }
        };

    let dmem_probe =
        curated_apps::probe_dmem_cgroup_support(root, driver_name, driver_version, nvidia_open);
    let views = curated_apps::curated_apps_for_distro(profile, &desktops, &dmem_probe);
    (views, dmem_probe)
}

fn load_curated_desktop(
    root: &SysRoot,
    home: Option<&Path>,
    installed_pkgs: &[dpkg::Package],
    nvidia: &NvidiaPageModel,
    profile: &DistroProfile,
) -> HyprlandDesktopOverview {
    let nvidia_loaded = nvidia.hardware.loaded_version.is_some();
    let readiness = curated::assess_hyprland_session_readiness(installed_pkgs, root, nvidia_loaded);
    let gpu_profile = detect_gpu_profile(root, nvidia);
    let hyprland_ver = installed_pkgs
        .iter()
        .find(|p| p.is_installed() && p.name == "hyprland")
        .map(|p| p.version.as_str());
    let noctalia_ver = installed_pkgs
        .iter()
        .find(|p| p.is_installed() && p.name == "noctalia")
        .map(|p| p.version.as_str());
    let hypr_config_style = hyprland_ver
        .map(noctalia_sync::hypr_config_style_for_version)
        .unwrap_or_else(|| {
            let xdg_current = std::env::var("XDG_CURRENT_DESKTOP").ok();
            let desktop_session = std::env::var("DESKTOP_SESSION").ok();
            let desktops = curated_apps::detect_desktop_environments(
                xdg_current.as_deref(),
                desktop_session.as_deref(),
                installed_pkgs,
            );
            curated::plan_hyprland_noctalia_recipe(profile, &desktops).config_style
        });
    let deploy_plan = home.and_then(|h| {
        let apps_dir = root.path("/usr/share/applications");
        let discovered = curated::discover_desktop_entries(&apps_dir);
        let files = crate::actions::render_hyprland_user_configs_for_distro(
            &gpu_profile,
            &discovered,
            profile.kind,
            hypr_config_style,
        )
        .ok()?;
        curated::plan_user_config_deploy(&h.join(".config"), &files, "20260101-000000", true, false)
            .ok()
    });
    let pairing = noctalia_sync::assess_hyprland_noctalia_pairing_for_distro(
        profile,
        hyprland_ver,
        noctalia_ver,
        None,
    );
    let norse_cursor_installed = root
        .path("/usr/share/icons/Norse-Cursor-Type-1/manifest.hl")
        .is_file()
        || root
            .path("/usr/share/icons/Norse-Cursor-Type-1/index.theme")
            .is_file();
    HyprlandDesktopOverview {
        readiness,
        gpu_profile,
        deploy_plan,
        pairing,
        norse_cursor_installed,
        checking_noctalia_latest: false,
        installing_hyprland_noctalia: false,
        noctalia_check_error: None,
    }
}

fn load_amd_graphics_model(
    root: &SysRoot,
    installed_pkgs: &[dpkg::Package],
    kernels: &KernelPageModel,
    username: &str,
) -> AmdGraphicsViewModel {
    let running_kernel = kernels.running.as_ref().map(|k| k.release.clone());
    let current_user = (!username.trim().is_empty()).then_some(username.trim());
    let env_hsa = std::env::var("HSA_OVERRIDE_GFX_VERSION")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let report = amd::probe_amd_hardware(
        root,
        installed_pkgs,
        running_kernel.as_deref(),
        current_user,
        env_hsa.as_deref(),
    );

    let mesa_version = installed_pkgs
        .iter()
        .find(|p| p.is_installed() && p.name == "mesa-vulkan-drivers" && p.arch == "amd64")
        .or_else(|| {
            installed_pkgs
                .iter()
                .find(|p| p.is_installed() && p.name == "mesa-vulkan-drivers")
        })
        .map(|p| p.version.clone());

    AmdGraphicsViewModel {
        report,
        mesa_version,
        running_kernel,
    }
}

fn read_regular_bytes_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > limit {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn read_regular_utf8_bounded(path: &Path, limit: u64) -> Option<String> {
    let bytes = read_regular_bytes_bounded(path, limit)?;
    String::from_utf8(bytes).ok()
}

struct NorseLimineDefaults {
    enabled: bool,
    signer_mode: Option<SignerMode>,
    snapper_policy: String,
    snapper_depth: u8,
}

impl Default for NorseLimineDefaults {
    fn default() -> Self {
        Self {
            enabled: false,
            signer_mode: None,
            snapper_policy: "recent".to_owned(),
            snapper_depth: 5,
        }
    }
}

fn parse_norse_limine_defaults(text: &str) -> NorseLimineDefaults {
    let mut out = NorseLimineDefaults::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = raw_val.trim().trim_matches('"').trim_matches('\'').trim();
        match key {
            "LIMINE_ENABLED" => {
                out.enabled = matches!(val.to_ascii_lowercase().as_str(), "yes" | "true" | "1");
            }
            "LIMINE_SIGNER_MODE" => {
                out.signer_mode = match val.to_ascii_lowercase().as_str() {
                    "shim-mok" => Some(SignerMode::ShimMok),
                    "sbctl" => Some(SignerMode::Sbctl),
                    "unsigned" => Some(SignerMode::Unsigned),
                    _ => None,
                };
            }
            "SNAPPER_BOOT_POLICY" => {
                if !val.is_empty() {
                    out.snapper_policy = val.to_owned();
                }
            }
            "SNAPPER_BOOT_DEPTH" => {
                if let Ok(d) = val.parse::<u8>() {
                    out.snapper_depth = d.clamp(1, 10);
                }
            }
            _ => {}
        }
    }
    out
}

fn verify_limine_conf_kernel_assets(
    root: &SysRoot,
    esp_logical: &Path,
    conf_text: &str,
    release: &str,
) -> (bool, bool) {
    let vmlinuz_name = format!("vmlinuz-{release}");
    let initrd_name = format!("initrd.img-{release}");
    let mut vmlinuz_entry = false;
    let mut initrd_entry = false;
    let mut vmlinuz_hash_ok = false;
    let mut initrd_hash_ok = false;

    for raw_line in conf_text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("path:") {
            if let Some(after_boot) = rest.trim().strip_prefix("boot():/") {
                let (rel, hash_opt) = match after_boot.split_once('#') {
                    Some((r, h)) => (r.trim(), Some(h.trim())),
                    None => (after_boot.trim(), None),
                };
                if rel.ends_with(&format!("/{vmlinuz_name}")) || rel == vmlinuz_name {
                    vmlinuz_entry = true;
                    if let Some(hash) = hash_opt {
                        let asset_host = root.path(esp_logical.join(rel));
                        if limine::verify_blake2b_asset(&asset_host, hash).unwrap_or(false) {
                            vmlinuz_hash_ok = true;
                        }
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("module_path:")
            && let Some(after_boot) = rest.trim().strip_prefix("boot():/")
        {
            let (rel, hash_opt) = match after_boot.split_once('#') {
                Some((r, h)) => (r.trim(), Some(h.trim())),
                None => (after_boot.trim(), None),
            };
            if rel.ends_with(&format!("/{initrd_name}")) || rel == initrd_name {
                initrd_entry = true;
                if let Some(hash) = hash_opt {
                    let asset_host = root.path(esp_logical.join(rel));
                    if limine::verify_blake2b_asset(&asset_host, hash).unwrap_or(false) {
                        initrd_hash_ok = true;
                    }
                }
            }
        }
    }

    (
        vmlinuz_entry && initrd_entry,
        vmlinuz_hash_ok && initrd_hash_ok,
    )
}

fn load_bootloader_model(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    installed_pkgs: &[dpkg::Package],
    kernels: &KernelPageModel,
) -> BootloaderOverviewModel {
    let esp = limine::probe_esp_with_df(root, runner);
    let (esp_total_mb, esp_free_mb, esp_logical, scan_shadowing) = match &esp {
        EspProbe::Present(info) => (info.total_mb, info.free_mb, info.mount_point.clone(), true),
        EspProbe::Absent => {
            let default_esp = PathBuf::from("/boot/efi");
            let dir_exists = root.path(&default_esp).is_dir();
            (None, None, default_esp, dir_exists)
        }
        EspProbe::CannotLook(_) => (None, None, PathBuf::from("/boot/efi"), false),
    };

    let defaults_raw = read_regular_utf8_bounded(
        &root.path(NORSE_LIMINE_DEFAULT_PATH),
        MAX_LIMINE_DEFAULT_BYTES,
    );
    let defaults = defaults_raw
        .as_deref()
        .map(parse_norse_limine_defaults)
        .unwrap_or_default();
    let limine_zone1 = defaults_raw
        .as_deref()
        .map(limine::LimineZone1Config::parse_defaults)
        .unwrap_or_default();

    let limine_conf_logical = esp_logical.join(limine::LIMINE_CONF_REL);
    let limine_conf_bytes =
        read_regular_bytes_bounded(&root.path(&limine_conf_logical), MAX_LIMINE_CONF_BYTES);
    let limine_conf_text = limine_conf_bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_owned);
    let limine_conf_hash = limine_conf_bytes.as_deref().map(limine::blake2b_512_hex);

    let shim_efi_logical = esp_logical.join(limine::LIMINE_SHIM_SECOND_STAGE_REL);
    let direct_efi_logical = esp_logical.join(limine::LIMINE_EFI_REL);
    let shim_efi_exists = root.path(&shim_efi_logical).is_file();
    let direct_efi_exists = root.path(&direct_efi_logical).is_file();

    let signer_mode = defaults.signer_mode.unwrap_or(if shim_efi_exists {
        SignerMode::ShimMok
    } else if direct_efi_exists {
        SignerMode::Unsigned
    } else {
        SignerMode::ShimMok
    });

    let active_efi_logical = match signer_mode {
        SignerMode::ShimMok if shim_efi_exists => Some(shim_efi_logical),
        SignerMode::Sbctl | SignerMode::Unsigned if direct_efi_exists => Some(direct_efi_logical),
        _ if shim_efi_exists => Some(shim_efi_logical),
        _ if direct_efi_exists => Some(direct_efi_logical),
        _ => None,
    };

    let limine_deployed = limine_conf_text.is_some() || active_efi_logical.is_some();
    let enrollment = active_efi_logical
        .as_deref()
        .and_then(|p| read_regular_bytes_bounded(&root.path(p), MAX_LIMINE_EFI_BYTES))
        .map(|bytes| limine::inspect_enrollment(&bytes));

    let efi_enrolled_and_matches = match (&enrollment, &limine_conf_hash) {
        (Some(Enrollment::Enrolled(enrolled_hex)), Some(conf_hex)) => enrolled_hex == conf_hex,
        _ => false,
    };

    let shadowing_menus: Vec<String> = if scan_shadowing {
        let esp_host = root.path(&esp_logical);
        limine::find_shadowing_menus(&esp_host)
            .into_iter()
            .map(|p| {
                let rel = p.strip_prefix(&esp_host).unwrap_or(&p);
                esp_logical.join(rel).display().to_string()
            })
            .collect()
    } else {
        Vec::new()
    };

    let mountinfo = std::fs::read_to_string(root.path("/proc/self/mountinfo")).unwrap_or_default();
    let snap_dir = limine::discover_root_snapper_config(root)
        .map(|c| c.snapshot_dir().to_string_lossy().into_owned())
        .unwrap_or_else(|| "/.snapshots".to_owned());
    let overlay_lock = limine::detect_booted_snapshot_or_overlay(&mountinfo, &snap_dir);

    let grub_cfg = grub::read_config(root);
    let grub_drop_in_present = root.path(grub::CMDLINE_DROP_IN_PATH).is_file();
    let grub_audit = grub::audit_boot(root);
    let grub_audit_ref = (!grub_audit.is_permission_denied()).then_some(&grub_audit);
    let grub_present = !grub_audit.entries.is_empty() || root.path(grub::GRUB_CFG_PATH).is_file();
    let grub_entry_count = grub_audit.entries.len();

    let secure_boot_enabled = kernels
        .secureboot
        .as_ref()
        .is_some_and(|s| s.secure_boot == SecureBoot::Enabled);
    let mok_enrolled = kernels
        .secureboot
        .as_ref()
        .is_some_and(|s| s.mok_state == MokState::Enrolled);

    let dracut_installed = root.path("/usr/bin/dracut").exists()
        || installed_pkgs
            .iter()
            .any(|p| p.is_installed() && matches!(p.name.as_str(), "dracut" | "dracut-core"));

    let mut releases: Vec<&str> = kernels
        .installed
        .iter()
        .map(|k| k.release.as_str())
        .collect();
    if let Some(ref run) = kernels.running
        && !releases.contains(&run.release.as_str())
    {
        releases.push(run.release.as_str());
    }

    let dual_reports: Vec<bootverify::DualLoaderTriadReport> = releases
        .iter()
        .map(|rel| {
            let grub_report =
                bootverify::verify_kernel_triad(root, rel, grub_audit_ref, None, None);
            if limine_deployed {
                let (entry_present, hashes_verified) = limine_conf_text
                    .as_deref()
                    .map(|conf| verify_limine_conf_kernel_assets(root, &esp_logical, conf, rel))
                    .unwrap_or((false, false));
                let limine_input = LimineTriadInput {
                    entry_present,
                    hashes_verified,
                    efi_enrolled_and_signed: efi_enrolled_and_matches,
                    detail_note: None,
                };
                bootverify::verify_dual_loader_triad(grub_report, Some(&limine_input))
            } else {
                bootverify::verify_dual_loader_triad(grub_report, None)
            }
        })
        .collect();

    let dual_verdict_summary = if dual_reports.is_empty() {
        "No kernels inspected".to_owned()
    } else {
        let incomplete = dual_reports
            .iter()
            .filter(|r| matches!(r.verdict, DualLoaderVerdict::Incomplete { .. }))
            .count();
        if incomplete > 0 {
            format!(
                "Incomplete: {incomplete} of {} kernel(s) have boot triad defects",
                dual_reports.len()
            )
        } else if dual_reports
            .iter()
            .all(|r| matches!(r.verdict, DualLoaderVerdict::DualBootReady))
        {
            format!(
                "DualBootReady: GRUB + Limine verified ({} kernel(s))",
                dual_reports.len()
            )
        } else {
            format!(
                "GrubOnlyReady: GRUB verified ({} kernel(s)), Limine inactive",
                dual_reports.len()
            )
        }
    };

    let eac_snap = eac::probe_eac_readiness(root, runner);
    let eac_plan = eac::plan_eac_setup(&eac_snap);
    let eac_boot_entry_staged =
        detect_eac_boot_entry_staged(root, runner, &esp_logical, &eac_snap);
    let eac_status = Some(EacBootloaderStatus {
        verdict: eac_plan.verdict,
        eac_kernel_installed: eac_snap.installed_eac_kernel.clone(),
        cert_enrolled_uefi_db: eac_snap.eac_cert_trust.is_enrolled(),
        tpm2_present: eac_snap.tpm2_present,
        iommu_enforcing: eac_snap.iommu_enabled && !eac_snap.iommu_passthrough_active,
        secure_boot_enabled: eac_snap.secure_boot_enabled,
        recovery_key_risk: eac_snap.luks_tpm_pcr_bound.is_some()
            || eac_snap.windows_bitlocker_risk,
        eac_boot_entry_staged,
        findings: eac_plan
            .findings
            .into_iter()
            .map(|f| f.summary)
            .collect(),
    });

    let installed_non_eac_kernels: Vec<String> = releases
        .iter()
        .filter(|rel| !rel.to_ascii_lowercase().contains("cachyos-eac"))
        .map(|rel| (*rel).to_owned())
        .collect();
    let sdboot_installed_kernels: Vec<String> =
        releases.iter().map(|rel| (*rel).to_owned()).collect();

    let sdboot_defaults_raw = read_regular_utf8_bounded(
        &root.path(sdboot::SDBOOT_DEFAULTS_FILE),
        MAX_LIMINE_DEFAULT_BYTES,
    );
    let sdboot_config = sdboot_defaults_raw
        .as_deref()
        .map(sdboot::SdBootConfig::parse_defaults)
        .unwrap_or_default();
    let sdboot_profile = sdboot_config.profile;
    let sdboot_loader_conf_present = root
        .path(esp_logical.join(sdboot::SDBOOT_LOADER_CONF_REL))
        .is_file();
    let sdboot_efi_present = root.path(esp_logical.join(sdboot::SDBOOT_EFI_REL)).is_file()
        || root
            .path(esp_logical.join(sdboot::SDBOOT_SHIM_SECOND_STAGE_REL))
            .is_file();
    let sdboot_deployed = sdboot_efi_present
        || (sdboot_loader_conf_present && sdboot_defaults_raw.is_some());
    let sdboot_entry_count = std::fs::read_dir(root.path(esp_logical.join(sdboot::SDBOOT_ENTRIES_DIR_REL)))
        .ok()
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("conf"))
                .count()
        })
        .unwrap_or(0);
    let sdboot_active = sdboot_deployed
        && !defaults.enabled
        && runner
            .run(&Cmd::parsed("/usr/bin/efibootmgr").arg("-v").timeout(Duration::from_secs(3)))
            .ok()
            .filter(|out| out.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .is_some_and(|efiboot| {
                let first_order = limine::parse_boot_order(&efiboot)
                    .into_iter()
                    .next();
                let sd_num = sdboot::find_sdboot_bootnum_for_esp(&efiboot, None);
                first_order.is_some() && first_order == sd_num
            });
    let sdboot_dracut_overlay = sdboot::detect_initramfs_overlay_support(root);

    let refind_installed_kernels = installed_non_eac_kernels.clone();
    let refind_defaults_raw = read_regular_utf8_bounded(
        &root.path(refind::REFIND_DEFAULTS_FILE),
        MAX_LIMINE_DEFAULT_BYTES,
    );
    let refind_config = refind_defaults_raw
        .as_deref()
        .map(refind::RefindConfig::parse_defaults)
        .unwrap_or_default();
    let refind_efi_present = root
        .path(esp_logical.join(refind::REFIND_EFI_REL))
        .is_file();
    let refind_conf_present = root
        .path(esp_logical.join(refind::REFIND_CONF_REL))
        .is_file();
    let refind_deployed = refind_efi_present || refind_conf_present;
    let refind_btrfs_driver = root
        .path(esp_logical.join(refind::REFIND_BTRFS_DRIVER_REL))
        .is_file();
    let refind_dropin_raw = read_regular_utf8_bounded(
        &root.path(esp_logical.join(refind::REFIND_DROPIN_REL)),
        MAX_LIMINE_DEFAULT_BYTES,
    );
    let refind_conf_raw = read_regular_utf8_bounded(
        &root.path(esp_logical.join(refind::REFIND_CONF_REL)),
        MAX_LIMINE_DEFAULT_BYTES,
    );
    let refind_eac_hidden = refind_dropin_raw
        .as_deref()
        .is_some_and(refind::has_eac_dont_scan_hygiene)
        || refind_conf_raw
            .as_deref()
            .is_some_and(refind::has_eac_dont_scan_hygiene)
        || (!refind_deployed && refind_config.hide_eac_entries);
    let refind_prev_boot_efivar = root
        .path("/sys/firmware/efi/efivars/PreviousBoot-36d08fa7-cf0b-42f5-8f14-68df73ed3740")
        .is_file();
    let refind_active = refind_prev_boot_efivar
        || (refind_deployed
            && !defaults.enabled
            && !sdboot_active
            && runner
                .run(
                    &Cmd::parsed("/usr/bin/efibootmgr")
                        .arg("-v")
                        .timeout(Duration::from_secs(3)),
                )
                .ok()
                .filter(|out| out.success())
                .and_then(|out| String::from_utf8(out.stdout).ok())
                .is_some_and(|efiboot| {
                    let first_order = limine::parse_boot_order(&efiboot).into_iter().next();
                    let rf_num = refind::find_refind_bootnum_for_esp(&efiboot, None);
                    first_order.is_some() && first_order == rf_num
                }));
    let refind_signed_ok = None;

    BootloaderOverviewModel {
        esp,
        esp_total_mb,
        esp_free_mb,
        grub_present,
        grub_entry_count,
        grub_cmdline_default: grub_cfg.cmdline_linux_default,
        grub_cmdline_linux: grub_cfg.cmdline_linux,
        grub_drop_in_present,
        limine_deployed,
        limine_enabled: defaults.enabled,
        signer_mode,
        secure_boot_enabled,
        mok_enrolled,
        shadowing_menus,
        overlay_lock,
        snapper_policy: defaults.snapper_policy,
        snapper_depth: defaults.snapper_depth,
        dual_verdict_summary,
        dracut_installed,
        eac: eac_status,
        limine_zone1,
        installed_non_eac_kernels,
        sdboot_deployed,
        sdboot_active,
        sdboot_profile,
        sdboot_config,
        sdboot_entry_count,
        sdboot_loader_conf_present,
        sdboot_dracut_overlay,
        sdboot_installed_kernels,
        refind_deployed,
        refind_active,
        refind_btrfs_driver,
        refind_eac_hidden,
        refind_signed_ok,
        refind_config,
        refind_installed_kernels,
    }
}

/// Detects whether the isolated CachyOS EAC `systemd-boot` entry is staged on this host without
/// requiring root privileges.
///
/// Debian commonly mounts `/boot/efi` with `umask=0077` (`0700 root:root`), so unprivileged GUI
/// processes receive `PermissionDenied` when probing inside `/boot/efi/EFI/cachyos-eac`. In that
/// case we fall back to world-readable staging artifacts: currently running an EAC kernel, the
/// installed Norse EAC initramfs hook + signed `systemd-bootx64.efi` payload, or an existing
/// `efibootmgr -v` entry pointing to `\EFI\cachyos-eac\systemd-bootx64.efi`.
fn detect_eac_boot_entry_staged(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    esp_logical: &Path,
    eac_snap: &eac::EacProbeSnapshot,
) -> bool {
    if root
        .path(esp_logical.join("EFI/cachyos-eac/systemd-bootx64.efi"))
        .is_file()
    {
        return true;
    }
    if eac_snap
        .running_kernel
        .as_deref()
        .is_some_and(eac::is_eac_kernel_release)
    {
        return true;
    }
    if root.path(eac::EAC_INITRAMFS_HOOK_PATH).is_file()
        && root.path(eac::EAC_SYSTEMD_BOOT_EFI_PATH).is_file()
    {
        return true;
    }
    let cmd = Cmd::new("efibootmgr")
        .arg("-v")
        .timeout(Duration::from_secs(5));
    if let Ok(out) = runner.run(&cmd)
        && out.code == Some(0)
        && eac::find_eac_bootnum_from_efibootmgr(&String::from_utf8_lossy(&out.stdout)).is_some()
    {
        return true;
    }
    false
}

fn format_protection_reason(reason: &ProtectionReason) -> String {
    match reason {
        ProtectionReason::ActiveSystemMount(path) => {
            format!("Active system mount ({})", path.display())
        }
        ProtectionReason::ActiveRootBtrfsDevice => "Active root Btrfs volume".to_owned(),
        ProtectionReason::SwapPartition => "Active or configured Linux swap partition".to_owned(),
        ProtectionReason::EfiSystemPartition => "EFI System Partition (bootloader)".to_owned(),
        ProtectionReason::BiosBootPartition => "BIOS Boot partition".to_owned(),
        ProtectionReason::MicrosoftReserved => "Microsoft Reserved partition".to_owned(),
        ProtectionReason::WindowsRecovery => "Windows Recovery partition".to_owned(),
        ProtectionReason::SiblingLinuxOs(name) => {
            format!("Sibling Linux installation ({name}) — multiboot protected")
        }
        ProtectionReason::WindowsOsVolume => "Windows OS volume — dual-boot protected".to_owned(),
        ProtectionReason::StorageContainerMember(kind) => {
            format!("Storage container member ({kind})")
        }
        ProtectionReason::ReadOnlyOpticalOrLive => "Read-only optical or live media".to_owned(),
        ProtectionReason::DuplicateFilesystemUuid(uuid) => {
            format!("Duplicate filesystem UUID ({uuid}) - cloned disk protection")
        }
    }
}

fn read_current_user_ugid(root: &SysRoot) -> (u32, u32) {
    let status_text = std::fs::read_to_string(root.path("/proc/self/status"))
        .or_else(|_| std::fs::read_to_string("/proc/self/status"))
        .unwrap_or_default();
    let mut uid = disks::MIN_USER_ID;
    let mut gid = disks::MIN_USER_ID;
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:")
            && let Some(first) = rest.split_whitespace().next()
            && let Ok(parsed) = first.parse::<u32>()
            && (disks::MIN_USER_ID..=disks::MAX_USER_ID).contains(&parsed)
        {
            uid = parsed;
        } else if let Some(rest) = line.strip_prefix("Gid:")
            && let Some(first) = rest.split_whitespace().next()
            && let Ok(parsed) = first.parse::<u32>()
            && (disks::MIN_USER_ID..=disks::MAX_USER_ID).contains(&parsed)
        {
            gid = parsed;
        }
    }
    (uid, gid)
}

fn find_managed_fstab_entry<'a>(
    fstab: &'a disks::FstabDocument,
    dev: &disks::BlockDevice,
    mount_point: Option<&str>,
) -> Option<&'a disks::FstabEntry> {
    fstab.entries().find(|entry| {
        if !entry.is_managed() {
            return false;
        }
        if let Some(mp) = mount_point
            && entry.mount_point == std::path::Path::new(mp)
        {
            return true;
        }
        match &entry.spec {
            disks::FstabSpec::Uuid(u) => dev
                .uuid
                .as_deref()
                .is_some_and(|nu| nu.eq_ignore_ascii_case(u)),
            disks::FstabSpec::PartUuid(p) => dev
                .partuuid
                .as_deref()
                .is_some_and(|np| np.eq_ignore_ascii_case(p)),
            disks::FstabSpec::Label(l) => dev.label.as_deref() == Some(l.as_str()),
            disks::FstabSpec::DevicePath(d) => d == &dev.path,
            disks::FstabSpec::Other(_) => false,
        }
    })
}

fn load_disks_model(root: &SysRoot, runner: &dyn CommandRunner) -> DisksPageModel {
    let inv = disks::probe_inventory(root, runner);
    let write_gate_open = gates::decide(gates::Group::DiskMount, gates::Context::Explicit, || {
        gates::read_drill(root, gates::Day::today())
    })
    .open;
    let (owner_uid, owner_gid) = read_current_user_ugid(root);

    let partitions = inv
        .volumes
        .into_iter()
        .map(|vol| {
            let transport = match vol.effective_transport {
                Transport::Nvme => "NVMe",
                Transport::Sata => "SATA",
                Transport::Usb => "USB",
                Transport::Mmc => "MMC",
                Transport::Scsi => "SCSI",
                Transport::Virtio => "VirtIO",
                Transport::Unknown => "Disk",
            }
            .to_owned();

            let fs_label = vol
                .device
                .label
                .clone()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let partuuid = vol
                .device
                .partuuid
                .clone()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let label = fs_label
                .clone()
                .or_else(|| {
                    vol.device
                        .partlabel
                        .clone()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_default();
            let disk_model = vol
                .parent_disk_name
                .clone()
                .or_else(|| vol.device.model.clone())
                .unwrap_or_default();
            let uuid = vol
                .device
                .uuid
                .clone()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_default();
            let fs_type = vol.device.fstype.clone().unwrap_or_default();
            let live_mount = vol
                .device
                .mountpoints
                .first()
                .map(|p| p.display().to_string());

            let (mount_point, is_mounted, is_managed, is_system_locked, lock_reason, fstab_unmanaged) =
                match &vol.status {
                    PartitionStatus::SystemProtected(reasons) => {
                        let reason_text = if reasons.is_empty() {
                            "Protected system or multiboot partition".to_owned()
                        } else {
                            reasons
                                .iter()
                                .map(format_protection_reason)
                                .collect::<Vec<_>>()
                                .join("; ")
                        };
                        (
                            live_mount,
                            !vol.device.mountpoints.is_empty(),
                            false,
                            true,
                            Some(reason_text),
                            false,
                        )
                    }
                    PartitionStatus::EncryptedLocked => (
                        None,
                        false,
                        false,
                        true,
                        Some("Locked LUKS encrypted partition - unlock before mounting.".to_owned()),
                        false,
                    ),
                    PartitionStatus::ManagedMounted { mount_point, .. } => (
                        Some(mount_point.display().to_string()),
                        true,
                        true,
                        false,
                        None,
                        false,
                    ),
                    PartitionStatus::ManagedConfigured { mount_point, .. } => (
                        Some(mount_point.display().to_string()),
                        false,
                        true,
                        false,
                        None,
                        false,
                    ),
                    PartitionStatus::UnmanagedConfigured {
                        mount_point,
                        mounted,
                    } => (
                        Some(mount_point.display().to_string()),
                        *mounted,
                        false,
                        false,
                        None,
                        true,
                    ),
                    PartitionStatus::MountedEphemeral { mount_point } => (
                        Some(mount_point.display().to_string()),
                        true,
                        false,
                        false,
                        None,
                        false,
                    ),
                    PartitionStatus::UnmountedAvailable => {
                        (None, false, false, false, None, false)
                    }
                    PartitionStatus::UnsupportedOrUnformatted => (
                        live_mount,
                        !vol.device.mountpoints.is_empty(),
                        false,
                        true,
                        Some(
                            "Unsupported or unformatted partition (mount-only wizard never formats disks)."
                                .to_owned(),
                        ),
                        false,
                    ),
                };

            let (existing_identify_as, existing_fstab_options, existing_fstab_passno) =
                if is_managed
                    && let Some(entry) =
                        find_managed_fstab_entry(&inv.fstab, &vol.device, mount_point.as_deref())
                {
                    let scheme = match &entry.spec {
                        disks::FstabSpec::Uuid(_) => Some(DiskIdentifyAs::Uuid),
                        disks::FstabSpec::PartUuid(_) => Some(DiskIdentifyAs::PartUuid),
                        disks::FstabSpec::Label(_) => Some(DiskIdentifyAs::Label),
                        _ => None,
                    };
                    (
                        scheme,
                        Some(entry.options.join(",")),
                        Some(entry.passno),
                    )
                } else {
                    (None, None, None)
                };

            DiskPartitionView {
                device_path: vol.device.path,
                label,
                disk_model,
                uuid,
                partuuid,
                fs_label,
                fs_type,
                transport,
                size_bytes: vol.device.size_bytes,
                mount_point,
                is_mounted,
                is_managed,
                is_system_locked,
                lock_reason,
                fstab_unmanaged,
                existing_identify_as,
                existing_fstab_options,
                existing_fstab_passno,
            }
        })
        .collect();

    let status_banner = (!inv.warnings.is_empty()).then(|| inv.warnings.join(" "));

    DisksPageModel {
        partitions,
        write_gate_open,
        owner_uid,
        owner_gid,
        status_banner,
    }
}

fn load_snapshots_model(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    tx_history: &[TransactionRecord],
) -> SnapshotsPageModel {
    let report = snapshots::inspect(runner, root, tx_history.to_vec());
    let status_note = match &report.backend {
        SnapshotBackend::Snapper { .. } => report.txlog_warning.clone(),
        SnapshotBackend::PermissionDenied { detail } => Some(detail.clone()),
        SnapshotBackend::Unavailable { reason } => {
            if report.snapper_root_config_present || report.apt_80snapper_hook {
                Some(reason.clone())
            } else {
                report.txlog_warning.clone()
            }
        }
    };
    let rows = report
        .snapshots
        .into_iter()
        .map(|entry| {
            let kind = match entry.kind {
                SnapshotType::Single => "single".to_owned(),
                SnapshotType::Pre => "pre".to_owned(),
                SnapshotType::Post => "post".to_owned(),
                SnapshotType::Other(other) => other,
            };
            SnapshotRow {
                number: u32::try_from(entry.number).unwrap_or(u32::MAX),
                kind,
                date: entry.date.unwrap_or_default(),
                description: entry.description,
                cleanup: entry.cleanup,
            }
        })
        .collect();

    SnapshotsPageModel {
        apt_hook_present: report.apt_80snapper_hook || report.apt_hook_path.is_some(),
        apt_hook_path: report.apt_hook_path.map(|p| p.display().to_string()),
        snapper_configured: report.snapper_root_config_present,
        root_fs: report.root_fs.fstype,
        status_note,
        snapshots: rows,
        transactions: report.transactions,
    }
}

fn infer_firmware_driver(blob: &str) -> String {
    let trimmed = blob
        .trim()
        .trim_start_matches("/usr/lib/firmware/")
        .trim_start_matches("/lib/firmware/")
        .trim_start_matches("./");
    if let Some((dir, _)) = trimmed.split_once('/')
        && !dir.is_empty()
    {
        return dir.to_owned();
    }
    if let Some((prefix, _)) = trimmed.split_once(['-', '_'])
        && !prefix.is_empty()
    {
        return prefix.to_owned();
    }
    "kernel".to_owned()
}

fn load_firmware_model(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    installed_pkgs: &[dpkg::Package],
    running_kernel: Option<String>,
) -> FirmwarePageModel {
    let report = firmware::scan(runner, root, installed_pkgs);
    let log_access = match report.log_access {
        LogAccess::Readable { .. } => FirmwareLogAccess::Readable,
        LogAccess::PermissionDenied { detail } => FirmwareLogAccess::PermissionDenied { detail },
        LogAccess::Unavailable { detail } => FirmwareLogAccess::Unavailable { detail },
    };
    let missing = report
        .missing
        .into_iter()
        .map(|item| {
            let driver = infer_firmware_driver(&item.blob);
            let suggested_package =
                (!item.package_installed).then_some(item.recommended_package);
            let log_line = (!item.sample_line.trim().is_empty()).then_some(item.sample_line);
            MissingFirmwareItem {
                firmware_path: item.blob,
                driver,
                suggested_package,
                log_line,
            }
        })
        .collect();

    FirmwarePageModel {
        log_access,
        missing,
        running_kernel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::nvidia::TrinityVerdict;
    use debian_update_core::sysadmin::HardwareGroup;
    use debian_update_core::testkit::{FakeRunner, Fixture, TempDir};
    use debian_update_core::txlog::{DeltaKind, PackageDelta, TransactionRecord, TxStatus};
    use std::fs;

    fn ok_fixture(id: &str, stdout: &str) -> Fixture {
        Fixture {
            id: id.to_owned(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            code: 0,
        }
    }

    #[test]
    fn empty_minimal_system_loads_without_panicking() {
        let dir = TempDir::new("du-gui-live-empty").expect("temp dir");
        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new();

        let data = load_live_data(&root, &runner, None, None, "alice");

        assert!(!data.doctor.findings.is_empty());
        assert!(data.sources.entries.is_empty());
        assert!(data.conffiles.entries.is_empty());
        assert!(data.conffile_previews.is_empty());
        assert!(!data.tweaks.is_empty());
        assert!(data.appimages.is_empty());
        assert!(!data.appimage_fuse.dev_fuse_present);
        assert!(data.extrepos.is_empty());
        assert!(data.debget_pkgs.is_empty());
        assert_eq!(
            data.nvidia.trinity.verdict,
            TrinityVerdict::NoNvidiaHardware
        );
        assert!(data.nvidia.multiarch.is_none());
        assert!(data.failed_services.is_empty());
        assert!(data.tx_history.is_empty());
    }

    #[test]
    fn realistic_fixture_system_populates_all_live_models() {
        let dir = TempDir::new("du-gui-live-full").expect("temp dir");
        let root_path = dir.path().join("sysroot");
        let home_path = dir.path().join("home");
        let tx_dir = dir.path().join("state");
        fs::create_dir_all(&root_path).expect("mkdir sysroot");
        fs::create_dir_all(&home_path).expect("mkdir home");
        fs::create_dir_all(&tx_dir).expect("mkdir state");

        // Software sources fixture.
        let sources_dir = root_path.join("etc/apt/sources.list.d");
        fs::create_dir_all(&sources_dir).expect("mkdir sources.list.d");
        fs::write(
            sources_dir.join("debian.sources"),
            "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: sid\nComponents: main non-free-firmware\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n",
        )
        .expect("write debian.sources");

        // Conffile fixture (non-sensitive + sensitive).
        let ssh_dir = root_path.join("etc/ssh");
        fs::create_dir_all(&ssh_dir).expect("mkdir etc/ssh");
        fs::write(ssh_dir.join("sshd_config"), "PermitRootLogin no\n").expect("write sshd_config");
        fs::write(
            ssh_dir.join("sshd_config.dpkg-dist"),
            "PermitRootLogin prohibit-password\n",
        )
        .expect("write sshd_config.dpkg-dist");
        fs::write(root_path.join("etc/shadow"), "root:secret:19000\n").expect("write shadow");
        fs::write(root_path.join("etc/shadow.dpkg-dist"), "root:*:19000\n")
            .expect("write shadow.dpkg-dist");

        // Hardware groups fixture (/etc/group).
        fs::write(
            root_path.join("etc/group"),
            "sudo:x:27:alice\nvideo:x:44:alice\nrender:x:992:\n",
        )
        .expect("write /etc/group");

        // Transaction history fixture.
        let rec = TransactionRecord {
            id: "tx-001".to_owned(),
            started_utc: "2026-11-22T12:00:00Z".to_owned(),
            finished_utc: Some("2026-11-22T12:01:00Z".to_owned()),
            status: TxStatus::Succeeded,
            snapshot_note: "No snapshot hook".to_owned(),
            deltas: vec![PackageDelta {
                name: "mesa-vulkan-drivers".to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: Some("25.0.1-1".to_owned()),
                new_version: Some("25.0.2-1".to_owned()),
                kind: DeltaKind::Upgrade,
            }],
        };
        txlog::append_record(&tx_dir, &rec).expect("append tx record");

        // Runner fixtures for dpkg, foreign arch, and systemctl.
        let runner = FakeRunner::new()
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                ok_fixture("dpkg-query", "libfuse2t64\t2.9.9-8.1\tamd64\tii \tfuse\n"),
            )
            .on(
                &["/usr/bin/dpkg", "--print-foreign-architectures"],
                ok_fixture("dpkg-foreign", "i386\n"),
            )
            .on(&["/usr/bin/dpkg", "--audit"], ok_fixture("dpkg-audit", ""))
            .on(
                &[
                    "/usr/bin/systemctl",
                    "--failed",
                    "--plain",
                    "--no-legend",
                    "--no-pager",
                ],
                ok_fixture(
                    "systemctl-failed",
                    "cups.service loaded failed failed CUPS Scheduler\n",
                ),
            );

        let root = SysRoot::at(&root_path);
        let data = load_live_data(&root, &runner, Some(&home_path), Some(&tx_dir), "alice");

        assert_eq!(data.sources.entries.len(), 1);
        assert_eq!(data.conffiles.entries.len(), 2);
        assert_eq!(
            data.conffile_previews
                .get(Path::new("/etc/shadow.dpkg-dist")),
            Some(&DiffPreview::Redacted)
        );
        assert!(matches!(
            data.conffile_previews
                .get(Path::new("/etc/ssh/sshd_config.dpkg-dist")),
            Some(DiffPreview::Diff(_))
        ));
        assert!(data.appimage_fuse.libfuse2_installed);
        assert!(
            data.nvidia
                .multiarch
                .as_ref()
                .is_some_and(|m| m.i386_enabled)
        );
        assert_eq!(data.failed_services.len(), 1);
        assert_eq!(data.failed_services[0].unit, "cups.service");
        assert!(
            data.hardware_groups
                .iter()
                .any(|g| g.group == HardwareGroup::Sudo && g.user_is_member)
        );
        assert_eq!(data.tx_history.len(), 1);
        assert_eq!(data.tx_history[0].id, "tx-001");
    }

    #[test]
    fn upstream_deb_version_strips_epoch_and_revision() {
        assert_eq!(
            upstream_deb_version("580.95.05-1"),
            Some("580.95.05".to_owned())
        );
        assert_eq!(
            upstream_deb_version("1:580.95.05-2~bpo13+1"),
            Some("580.95.05".to_owned())
        );
        assert_eq!(
            upstream_deb_version("620.70.06"),
            Some("620.70.06".to_owned())
        );
        assert_eq!(upstream_deb_version("   "), None);
    }

    #[test]
    fn passive_kernels_probe_reads_cpu_level_mok_and_boot_triads() {
        use debian_update_core::bootverify::TriadVerdict;
        use debian_update_core::secureboot::MokState;
        use debian_update_core::sysroot::SECURE_BOOT_EFIVAR;

        let dir = TempDir::new("du-gui-live-kernels").expect("temp dir");
        let root_path = dir.path().join("sysroot");
        fs::create_dir_all(root_path.join("proc/sys/kernel")).expect("mkdir proc");
        fs::create_dir_all(root_path.join("boot/grub")).expect("mkdir boot/grub");
        fs::create_dir_all(root_path.join("var/lib/dkms")).expect("mkdir dkms");

        fs::write(
            root_path.join("proc/cpuinfo"),
            "vendor_id\t: AuthenticAMD\ncpu family\t: 25\nflags\t\t: avx avx2 bmi1 bmi2 f16c fma movbe xsave lzcnt avx512f avx512bw avx512cd avx512dq avx512vl avx512bf16 avx512vnni\n",
        )
        .expect("write cpuinfo");
        fs::write(
            root_path.join("proc/sys/kernel/osrelease"),
            "6.17.9-cachyos-norse\n",
        )
        .expect("write osrelease");
        fs::write(
            root_path.join("boot/vmlinuz-6.17.9-cachyos-norse"),
            b"kernel",
        )
        .expect("write vmlinuz");
        fs::write(
            root_path.join("boot/initrd.img-6.17.9-cachyos-norse"),
            b"initrd",
        )
        .expect("write initrd");
        fs::write(
            root_path.join("boot/grub/grub.cfg"),
            "menuentry 'Debian CachyOS' {\n  linux /boot/vmlinuz-6.17.9-cachyos-norse root=/dev/nvme0n1p2\n  initrd /boot/initrd.img-6.17.9-cachyos-norse\n}\n",
        )
        .expect("write grub.cfg");

        // Enable Secure Boot efivar + MOK keypair.
        let efivar_path = root_path.join(SECURE_BOOT_EFIVAR.trim_start_matches('/'));
        fs::create_dir_all(efivar_path.parent().expect("efivar parent")).expect("mkdir efivars");
        fs::write(&efivar_path, [6u8, 0, 0, 0, 1]).expect("write SecureBoot efivar");
        fs::write(root_path.join("var/lib/dkms/mok.key"), b"key").expect("write mok.key");
        fs::write(root_path.join("var/lib/dkms/mok.pub"), b"der").expect("write mok.pub");

        let runner = FakeRunner::new()
            .on(
                &[preflight::DF, "-B1", "--output=avail,size", "/boot"],
                ok_fixture("df-boot", "Avail 1B-blocks\n420000000 1000000000\n"),
            )
            .on(
                &[secureboot::MOKUTIL, "--test-key", "/var/lib/dkms/mok.pub"],
                ok_fixture("mok-test", "/var/lib/dkms/mok.pub is already enrolled\n"),
            );

        let root = SysRoot::at(&root_path);
        let data = load_live_data(&root, &runner, None, None, "alice");

        assert_eq!(data.cpu_level, Some(CpuLevel::Znver4));
        assert_eq!(data.kernels.cpu_level, Some(CpuLevel::Znver4));
        assert_eq!(
            data.kernels.running.as_ref().map(|k| k.release.as_str()),
            Some("6.17.9-cachyos-norse")
        );
        assert_eq!(data.kernels.boot_free_bytes, Some(420_000_000));
        assert_eq!(data.kernels.boot_total_bytes, Some(1_000_000_000));
        assert_eq!(
            data.kernels.secureboot.as_ref().map(|s| s.secure_boot),
            Some(SecureBoot::Enabled)
        );
        assert_eq!(
            data.kernels.secureboot.as_ref().map(|s| s.mok_state),
            Some(MokState::Enrolled)
        );
        assert_eq!(
            data.boot_triads
                .get("6.17.9-cachyos-norse")
                .map(|r| &r.verdict),
            Some(&TriadVerdict::BootReady)
        );
        assert!(data.kernels.retention.is_some());
    }

    #[test]
    fn passive_amd_and_bootloader_probes_populate_view_models() {
        use debian_update_core::limine::{EspCapacityTier, OverlayBootLock};

        let dir = TempDir::new("du-gui-live-amd-boot").expect("temp dir");
        let root_path = dir.path().join("sysroot");
        let pci_gpu = root_path.join("sys/bus/pci/devices/0000:03:00.0");
        fs::create_dir_all(&pci_gpu).expect("mkdir pci gpu");
        fs::write(pci_gpu.join("vendor"), "0x1002\n").expect("write vendor");
        fs::write(pci_gpu.join("device"), "0x744c\n").expect("write device");
        fs::write(pci_gpu.join("class"), concat!("0x03", "0000\n")).expect("write class");
        fs::write(pci_gpu.join("uevent"), "DRIVER=amdgpu\n").expect("write uevent");
        fs::create_dir_all(root_path.join("dev")).expect("mkdir dev");
        fs::write(root_path.join("dev/kfd"), b"").expect("write kfd");
        fs::create_dir_all(root_path.join("sys/fs/cgroup")).expect("mkdir cgroup");
        fs::write(
            root_path.join("sys/fs/cgroup/cgroup.controllers"),
            "cpu memory io dmem\n",
        )
        .expect("write controllers");
        fs::create_dir_all(root_path.join("proc/self")).expect("mkdir proc/self");
        fs::create_dir_all(root_path.join("proc/sys/kernel")).expect("mkdir proc/sys/kernel");
        fs::write(root_path.join("proc/sys/kernel/osrelease"), "7.3.5-amd64\n")
            .expect("write osrelease");
        fs::write(
            root_path.join("proc/self/mountinfo"),
            "21 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw\n\
             22 21 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw\n",
        )
        .expect("write mountinfo");

        fs::create_dir_all(root_path.join("etc/default/grub.d")).expect("mkdir etc/default/grub.d");
        fs::write(
            root_path.join("etc/default/grub"),
            "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\nGRUB_CMDLINE_LINUX=\"console=tty0\"\n",
        )
        .expect("write default grub");
        fs::write(
            root_path.join("etc/default/grub.d/95-norse-cmdline.cfg"),
            "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\n",
        )
        .expect("write cmdline drop-in");
        fs::write(
            root_path.join("etc/default/norse-limine"),
            "LIMINE_ENABLED=yes\nLIMINE_SIGNER_MODE=shim-mok\nSNAPPER_BOOT_POLICY=daily\nSNAPPER_BOOT_DEPTH=7\n",
        )
        .expect("write norse-limine");
        fs::create_dir_all(root_path.join("boot/efi/EFI/limine")).expect("mkdir EFI/limine");
        fs::write(
            root_path.join("boot/efi/EFI/limine/limine.conf"),
            "timeout: 5\n",
        )
        .expect("write limine.conf");
        fs::create_dir_all(root_path.join("boot/grub")).expect("mkdir boot/grub");
        fs::write(
            root_path.join("boot/grub/grub.cfg"),
            "menuentry 'Debian' {\n  linux /boot/vmlinuz-7.3.5-amd64 root=/dev/nvme0n1p2\n  initrd /boot/initrd.img-7.3.5-amd64\n}\n",
        )
        .expect("write grub.cfg");

        let esp_host = root_path.join("boot/efi").display().to_string();
        let runner = FakeRunner::new()
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                ok_fixture(
                    "dpkg-query",
                    "mesa-vulkan-drivers\t26.2.6-1\tamd64\tii \tmesa\n\
                     firmware-amd-graphics\t20260410-1\tall\tii \tfirmware-nonfree\n\
                     dracut\t106-1\tall\tii \tdracut\n",
                ),
            )
            .on(
                &[
                    "/usr/bin/df",
                    "-B1",
                    "--output=size,avail,target",
                    esp_host.as_str(),
                ],
                ok_fixture(
                    "df-esp",
                    "1B-blocks Avail Mounted on\n1073741824 754974720 /boot/efi\n",
                ),
            );

        let root = SysRoot::at(&root_path);
        let data = load_live_data(&root, &runner, None, None, "alice");

        assert_eq!(data.amd_graphics.report.gpus.len(), 1);
        assert_eq!(data.amd_graphics.mesa_version.as_deref(), Some("26.2.6-1"));
        assert_eq!(
            data.amd_graphics.running_kernel.as_deref(),
            Some("7.3.5-amd64")
        );
        assert!(data.amd_graphics.report.dmem_cgroup_active);
        assert!(data.amd_graphics.report.kfd_present);

        assert!(matches!(data.bootloader.esp, EspProbe::Present(_)));
        assert_eq!(data.bootloader.esp_total_mb, Some(1024));
        assert_eq!(data.bootloader.esp_free_mb, Some(720));
        if let EspProbe::Present(ref info) = data.bootloader.esp {
            assert_eq!(info.capacity_tier, Some(EspCapacityTier::Optimal1GiBPlus));
        }
        assert!(data.bootloader.grub_present);
        assert_eq!(data.bootloader.grub_entry_count, 1);
        assert_eq!(data.bootloader.grub_cmdline_default, "quiet splash");
        assert_eq!(data.bootloader.grub_cmdline_linux, "console=tty0");
        assert!(data.bootloader.grub_drop_in_present);
        assert!(data.bootloader.limine_deployed);
        assert!(data.bootloader.limine_enabled);
        assert_eq!(data.bootloader.signer_mode, SignerMode::ShimMok);
        assert_eq!(data.bootloader.snapper_policy, "daily");
        assert_eq!(data.bootloader.snapper_depth, 7);
        assert_eq!(data.bootloader.overlay_lock, OverlayBootLock::WritableRoot);
        assert!(data.bootloader.dracut_installed);
    }

    #[test]
    fn detect_eac_boot_entry_staged_handles_unreadable_esp_and_non_eac_hosts() {
        let dir = TempDir::new("eac-staged-detect").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let empty_runner = FakeRunner::new();
        let mut snap = eac::probe_eac_readiness(&root, &empty_runner);

        // Clean non-EAC host without ESP file, running EAC kernel, hooks, or efibootmgr entry.
        assert!(!detect_eac_boot_entry_staged(
            &root,
            &empty_runner,
            Path::new("/boot/efi"),
            &snap
        ));

        // Unprivileged GUI when /boot/efi is 0700 root:root (cannot see EFI/cachyos-eac),
        // but host is currently running the EAC kernel.
        snap.running_kernel = Some("7.3.7-3-cachyos-eac".to_owned());
        assert!(detect_eac_boot_entry_staged(
            &root,
            &empty_runner,
            Path::new("/boot/efi"),
            &snap
        ));

        // Booted into normal kernel, /boot/efi unreadable, but Norse EAC hook + EFI payload exist.
        snap.running_kernel = Some("7.3.3-deb14-amd64".to_owned());
        fs::create_dir_all(dir.path().join("etc/initramfs/post-update.d")).expect("mkdir hook");
        fs::write(
            dir.path().join("etc/initramfs/post-update.d/95-norse-cachyos-eac-esp"),
            "#!/bin/sh\n",
        )
        .expect("write hook");
        fs::create_dir_all(dir.path().join("usr/share/norse-eac")).expect("mkdir norse-eac");
        fs::write(
            dir.path().join("usr/share/norse-eac/systemd-bootx64.efi"),
            b"MZ",
        )
        .expect("write efi");
        assert!(detect_eac_boot_entry_staged(
            &root,
            &empty_runner,
            Path::new("/boot/efi"),
            &snap
        ));
    }

    #[test]
    fn running_eac_kernel_whitelists_mok_as_not_needed_under_secure_boot() {
        let dir = TempDir::new("eac-mok-whitelist").expect("tempdir");
        fs::create_dir_all(dir.path().join("proc/sys/kernel")).expect("mkdir proc");
        fs::write(dir.path().join("proc/sys/kernel/osrelease"), "7.3.7-3-cachyos-eac\n")
            .expect("write osrelease");
        fs::create_dir_all(dir.path().join("sys/firmware/efi/efivars")).expect("mkdir efivars");
        fs::write(
            dir.path().join(
                "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            ),
            [0x06, 0x00, 0x00, 0x00, 0x01],
        )
        .expect("write SecureBoot=1");

        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new();
        let data = load_live_data(&root, &runner, None, None, "tux");
        let sb = data.kernels.secureboot.expect("secureboot status");
        assert_eq!(sb.secure_boot, SecureBoot::Enabled);
        assert_eq!(
            sb.mok_state,
            MokState::NotNeeded,
            "EAC kernel must be whitelisted from MOK enrollment checks"
        );
    }

    #[test]
    fn load_disks_model_keeps_uuid_partuuid_fs_label_distinct_and_reads_managed_stanza() {
        let dir = TempDir::new("live-disks-model").expect("tempdir");
        fs::create_dir_all(dir.path().join("etc")).expect("mkdir etc");
        fs::write(
            dir.path().join("etc/fstab"),
            "#Generated by debian-update\nPARTUUID=22223333-4444-4555-8666-777788889999  /mnt/DataDrive  f2fs  rw,exec,noatime,nofail,x-systemd.device-timeout=10s,x-gvfs-show,x-gvfs-name=DataDrive  0  2\n",
        )
        .expect("write fstab");

        let lsblk_json = r#"{
            "blockdevices": [{
                "name": "nvme1n1",
                "path": "/dev/nvme1n1",
                "type": "disk",
                "size": 1000000000000,
                "tran": "nvme",
                "children": [{
                    "name": "nvme1n1p1",
                    "path": "/dev/nvme1n1p1",
                    "type": "part",
                    "size": 1000000000000,
                    "fstype": "f2fs",
                    "uuid": null,
                    "partuuid": "22223333-4444-4555-8666-777788889999",
                    "partlabel": "GptOnlyName",
                    "label": null
                }]
            }]
        }"#;
        let runner = FakeRunner::new().on(
            &[
                disks::LSBLK_BIN,
                "-J",
                "-b",
                "-o",
                disks::LSBLK_COLUMNS,
            ],
            ok_fixture("lsblk-disks", lsblk_json),
        );

        let model = load_disks_model(&SysRoot::at(dir.path()), &runner);
        assert!(model.write_gate_open);
        assert_eq!(model.partitions.len(), 1);
        let p = &model.partitions[0];
        assert!(p.uuid.is_empty(), "missing fs UUID must not be stuffed with PARTUUID");
        assert_eq!(
            p.partuuid.as_deref(),
            Some("22223333-4444-4555-8666-777788889999")
        );
        assert!(p.fs_label.is_none(), "GPT PARTLABEL must not masquerade as filesystem LABEL");
        assert_eq!(p.label, "GptOnlyName");
        assert!(p.is_managed);
        assert_eq!(p.existing_identify_as, Some(DiskIdentifyAs::PartUuid));
        assert_eq!(p.existing_fstab_passno, Some(2));
        assert!(
            p.existing_fstab_options
                .as_deref()
                .is_some_and(|o| o.contains("x-gvfs-name=DataDrive"))
        );
    }

    #[test]
    fn detect_nvidia_userspace_version_handles_ubuntu_versioned_packages() {
        let make_pkg = |name: &str, version: &str, arch: &str| dpkg::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            arch: arch.to_owned(),
            status: "ii ".to_owned(),
            source: "nvidia-graphics-drivers-570".to_owned(),
        };

        let ubuntu_pkgs = vec![
            make_pkg("libnvidia-gl-570", "570.133.07-0ubuntu0.24.04.1", "i386"),
            make_pkg("nvidia-driver-570-open", "570.133.07-0ubuntu0.24.04.1", "amd64"),
        ];
        assert_eq!(
            detect_nvidia_userspace_version(&ubuntu_pkgs).as_deref(),
            Some("570.133.07")
        );

        let utils_only = vec![make_pkg("nvidia-utils-550", "550.120-0ubuntu0.24.04.1", "amd64")];
        assert_eq!(
            detect_nvidia_userspace_version(&utils_only).as_deref(),
            Some("550.120")
        );

        let transitional_ubuntu_pkgs = vec![
            make_pkg(
                "nvidia-driver-610-open",
                "615.78.08-0ubuntu1.26.10.1",
                "amd64",
            ),
            make_pkg(
                "nvidia-driver-620-open",
                "620.73.04-0ubuntu0.26.10.1",
                "amd64",
            ),
            make_pkg("nvidia-utils-620", "620.73.04-0ubuntu0.26.10.1", "amd64"),
        ];
        assert_eq!(
            detect_nvidia_userspace_version(&transitional_ubuntu_pkgs).as_deref(),
            Some("620.73.04")
        );

        let non_driver = vec![make_pkg("nvidia-driver-assistant", "0.18.0-1", "all")];
        assert_eq!(detect_nvidia_userspace_version(&non_driver), None);
    }

    #[test]
    fn load_live_data_populates_ubuntu_resolute_conf_preview_and_skips_systemctl_on_sysvinit() {
        use debian_update_core::distro::{DebianBase, DistroKind};

        let dir = TempDir::new("du-gui-live-ubuntu-sysv").expect("temp dir");
        let root_path = dir.path().join("sysroot");
        let home_path = dir.path().join("home");
        fs::create_dir_all(root_path.join("etc")).expect("mkdir etc");
        fs::create_dir_all(&home_path).expect("mkdir home");
        fs::write(
            root_path.join("etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\n",
        )
        .expect("write os-release");

        let runner = FakeRunner::new().on(
            &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
            ok_fixture(
                "dpkg-query",
                "hyprland\t0.53.3+ds-4\tamd64\tii \thyprland\n",
            ),
        );
        let data = load_live_data(&SysRoot::at(&root_path), &runner, Some(&home_path), None, "tux");
        assert_eq!(data.distro_profile.kind, DistroKind::Ubuntu);
        assert_eq!(data.distro_profile.base, DebianBase::UbuntuResolute2604);
        let plan = data
            .curated_desktop
            .deploy_plan
            .as_ref()
            .expect("deploy plan");
        assert!(
            plan.files
                .iter()
                .any(|f| f.rel_path == "hypr/hyprland.conf"),
            "Ubuntu 26.04 hyprland 0.53.3 must deploy .conf entrypoint"
        );
        assert!(
            !plan
                .files
                .iter()
                .any(|f| f.rel_path.ends_with(".lua")),
            "Ubuntu 26.04 hyprland 0.53.3 must not emit .lua modules"
        );

        // SysVinit fixture: inspect_failed_services_for_root must skip systemctl cleanly.
        let sysv_dir = TempDir::new("du-gui-live-sysv").expect("temp dir");
        let sysv_root = sysv_dir.path().join("sysroot");
        fs::create_dir_all(sysv_root.join("proc/1")).expect("mkdir proc/1");
        fs::write(sysv_root.join("proc/1/comm"), "init\n").expect("write comm");
        fs::create_dir_all(sysv_root.join("etc/init.d")).expect("mkdir init.d");
        let sysv_runner = FakeRunner::new();
        let sysv_data = load_live_data(&SysRoot::at(&sysv_root), &sysv_runner, None, None, "tux");
        assert!(sysv_data.failed_services.is_empty());
    }
}
