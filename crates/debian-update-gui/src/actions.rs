//! Non-blocking background action runner and testable command/filesystem helpers for GUI actions.
//!
//! Keeps the egui UI thread responsive by executing privileged helper runs (`pkexec
//! /usr/libexec/debian-update-helper`), unprivileged Flatpak (`--system`) queries/installs,
//! passive CachyOS mirror `.db` checks and unprivileged `.pkg.tar.zst` -> `.deb` bundle staging,
//! user-scope tweaks, allowlisted user Doctor fixes, AppImage lifecycle operations, and `$HOME`
//! Hyprland + Noctalia config deployment on a background thread, reporting typed [`ActionEvent`]s
//! back over an `mpsc` channel.
//!
//! All domain logic delegates directly to canonical [`debian_update_core`] modules
//! (`flatpak`, `appimage`, `tweaks`, `curated`, `cachyos`, `cachyos_mirror`, `nvidia`, `helper`,
//! `gates`) rather than duplicating subprocess or filesystem parsing. Strictly avoids shell
//! interpolation (`sh -c`), never uses `.unwrap()`, and validates all external operands.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use debian_update_core::appimage::{
    self, APPIMAGE_UPDATE_OPEN, AppImageUpdate, DiscoveredAppImage, ExternalManager, UpdateSource,
};
use debian_update_core::cachyos::{
    self, CpuLevel, HostAbiBaseline, KERNEL_INSTALL_OPEN, KernelTrack, NvidiaModuleRequirement,
    SignedArtifact,
};
use debian_update_core::cachyos_mirror::{
    self, CURL_BIN, DEFAULT_ARCH_MULTILIB_MIRROR, EacRuntimeStageConfig, KernelStageConfig,
    MirrorPackageRef, MirrorRankReport, MirrorRepoIndex, NvidiaStageConfig, StagedBundleResult,
};
use debian_update_core::curated::{
    self, ChassisProfile, GpuProfile, HYPRLAND_NOBLE_HOST_PLUMBING_PACKAGES, HyprConfigStyle,
    HyprlandCursorOptions, HyprlandHardwareOptions, HyprlandRecipeTier, HyprlandTemplateConfig,
    NORSE_CURSOR_THEME_ID, NoctaliaConfigOptions, RenderedConfigFile, UserConfigAction,
};
use debian_update_core::curated_apps::{
    self, CuratedGitHubAssetKind, CuratedGitHubUpdateSpec, DeliveryMethod,
};
use debian_update_core::debbuild::{
    self, Architecture, BuiltDeb, BundleArtifactEntry, DebPackageSpec, PackageName, TarCompression,
};
use debian_update_core::debver;
use debian_update_core::distro::{self, DebianBase, DistroKind, DistroProfile, GlibcVersion};
use debian_update_core::dpkg;
use debian_update_core::flatpak::{self, FlatpakSearchEntry};
use debian_update_core::gates;
use debian_update_core::helper::{
    self, HELPER_BIN, HelperError, HelperRequest, HelperVerb, SANITIZED_ENV,
};
use debian_update_core::jsonl;
use debian_update_core::kernel::KernelRelease;
use debian_update_core::noctalia_sync::{self, NoctaliaReleaseInfo};
use debian_update_core::nvidia::{
    self, NVIDIA_INSTALL_OPEN, NvidiaDriverBranch, PciNvidiaGpu, RustGuardDriverAdvice,
};
use debian_update_core::printer_maint::{
    self, HeadCleanChannel, MaintenanceLogEntry, PrinterTelemetry, PurgeChannels,
};
use debian_update_core::private_bundle::{self, BundleFile, FootprintIndex};
use debian_update_core::progress::{End, Event, Phase, Summary};
use debian_update_core::runner::{Cmd, CommandRunner, SystemRunner};
use debian_update_core::scanner::{
    self, DiscoveredScanner, ScanColorMode, ScanFormat, ScanImage, ScanSource, ScannerCapabilities,
};
use debian_update_core::self_update::{self, SelfUpdateRelease};
use debian_update_core::shield::CACHYOS_MIN_HOST_GLIBC;
use debian_update_core::sysroot::SysRoot;
use debian_update_core::tweaks::{self, TweakId};

/// Path to `pkexec` used to elevate into [`HELPER_BIN`].
pub const PKEXEC_BIN: &str = "/usr/bin/pkexec";
/// Path to `systemctl` for allowlisted `--user` service restarts and read-only status checks.
pub const SYSTEMCTL_BIN: &str = "/usr/bin/systemctl";
/// Path to `bash` for invoking staged local packaging scripts.
pub const BASH_BIN: &str = "/usr/bin/bash";
/// Path to `apt-cache` for read-only Debian package catalog searches.
pub const APT_CACHE_BIN: &str = "/usr/bin/apt-cache";
/// Path to `dpkg` for read-only foreign architecture queries.
pub const DPKG_BIN: &str = "/usr/bin/dpkg";
/// Path to `dpkg-deb` for read-only local `.deb` control-field inspection.
pub const DPKG_DEB_BIN: &str = "/usr/bin/dpkg-deb";
/// Default installed path of the Noctalia v5 sandboxed `.deb` builder script.
pub const INSTALLED_NOCTALIA_BUILDER: &str =
    "/usr/share/debian-update/scripts/build-noctalia-deb.sh";
/// Default installed path of the Ubuntu 24.04 (Noble) `/opt` Hyprland + Noctalia builder script.
pub const INSTALLED_NOBLE_OPT_BUILDER: &str =
    "/usr/share/debian-update/scripts/build-noble-hyprland-noctalia-opt.sh";
/// Default installed path of the trusted CachyOS OpenPGP keyring on Debian.
pub const DEFAULT_CACHYOS_KEYRING: &str = "/usr/share/keyrings/cachyos-keyring.gpg";
/// Path to `tar` for safe unprivileged extraction of GitHub Release tarballs.
const TAR_BIN: &str = "/usr/bin/tar";
const CURATED_GITHUB_CACHE_TTL_SECS: u64 = 6 * 3600;
const CURATED_GITHUB_PROBE_TIMEOUT: Duration = Duration::from_secs(8);

const MAX_FLATPAK_HITS: usize = 50;
const MAX_APT_HITS: usize = 60;
const APT_SEARCH_TIMEOUT: Duration = Duration::from_secs(30);
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(15);
const NOCTALIA_BUILD_TIMEOUT: Duration = Duration::from_secs(1800);
const NOCTALIA_MAX_DEB_BYTES: u64 = 256 * 1024 * 1024;
/// GitHub Releases API endpoint for the latest LACT release.
pub const LACT_RELEASES_API: &str =
    "https://api.github.com/repos/ilya-zlobintsev/LACT/releases/latest";
const LACT_ALLOWED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
const LACT_API_TIMEOUT: Duration = Duration::from_secs(30);
const LACT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
const LACT_MAX_JSON_BYTES: usize = 512 * 1024;
const LACT_MAX_DEB_BYTES: u64 = 128 * 1024 * 1024;
/// Official Epic Games Launcher native Linux amd64 `.deb` download URL.
pub const EPIC_GAMES_DEB_URL: &str = "https://launcher-public-service-prod06.ol.epicgames.com/launcher/api/installer/download/EpicGamesLauncher-x86_64.deb";
const EPIC_GAMES_MAX_DEB_BYTES: u64 = 256 * 1024 * 1024;
const EPIC_GAMES_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const DPKG_QUERY_TIMEOUT: Duration = Duration::from_secs(15);
/// Official Arch Linux `multilib` mirror base used for 32-bit `lib32-mangohud` companion libraries.
pub const ARCH_MULTILIB_MIRROR_BASE: &str = DEFAULT_ARCH_MULTILIB_MIRROR;
const MANGOHUD_BIN_NAMES: &[&str] = &["mangohud", "mangoapp", "mangohudctl", "mangoplot"];
const MANGOHUD_DEPENDS_AMD64: &str =
    "libc6, libgcc-s1, libgl1, libglfw3, libwayland-client0, libx11-6, libxkbcommon0, libvulkan1";
const MANGOHUD_DEPENDS_I386: &str =
    "libc6:i386, libgcc-s1:i386, libwayland-client0:i386, libxkbcommon0:i386";
/// Local Debian package name when repackaging CachyOS `scx-scheds`.
pub const SCX_SCHEDS_NORSE_DEB_NAME: &str = "scx-scheds-norse";
/// Local Debian package name when repackaging CachyOS `cachyos-ananicy-rules`.
pub const CACHYOS_ANANICY_RULES_NORSE_DEB_NAME: &str = "cachyos-ananicy-rules-norse";
/// Local isolated Debian package name for the pinned Limine bootloader binary + CLI.
pub const LIMINE_BIN_PACKAGE_NAME: &str = "norse-limine-bin";
/// Pinned upstream Limine release version bundled by 1-click install and unified updates.
pub const LIMINE_PINNED_VERSION: &str = debian_update_core::limine::TARGET_LIMINE_VERSION;
/// Pinned SHA-256 hex digest of official Limine `v12.11.3/limine-binary.tar.gz`.
pub const LIMINE_PINNED_SHA256: &str =
    "1bd3116e73f58024abd4b288e6045aa5b2b74a3be5326820c7b06a0a9a6d30e6";
const LIMINE_MAX_TARBALL_BYTES: u64 = 32 * 1024 * 1024;
const LIMINE_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

// ------------------------------------------------------------------ CachyOS track & mirror status

/// Selectable CachyOS kernel flavor/track for live mirror checks and 1-click install/update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CachyOsTrack {
    /// Default CachyOS kernel (`linux-cachyos`, BORE + Clang LTO).
    #[default]
    Standard,
    /// Long-Term Support CachyOS kernel (`linux-cachyos-lts`).
    Lts,
    /// BORE scheduler CachyOS kernel (`linux-cachyos-bore`).
    Bore,
    /// Upstream EEVDF scheduler with CachyOS patches (`linux-cachyos-eevdf`).
    Eevdf,
    /// BitMap Queue scheduler (`linux-cachyos-bmq`).
    Bmq,
    /// Real-Time PREEMPT_RT + BORE scheduler (`linux-cachyos-rt-bore`).
    RtBore,
    /// Security-hardened CachyOS kernel (`linux-cachyos-hardened`).
    Hardened,
    /// Throughput-tuned server CachyOS kernel (`linux-cachyos-server`).
    Server,
    /// Handheld / Steam Deck tuned CachyOS kernel (`linux-cachyos-deckify`).
    Deckify,
    /// Linux Release Candidate CachyOS kernel (`linux-cachyos-rc`).
    Rc,
    /// Easy Anti-Cheat Linux v2 CachyOS-signed kernel (`linux-cachyos-eac`, prebuilt modules only).
    Eac,
}

impl CachyOsTrack {
    /// All standard daily CachyOS kernel flavors in display order (EAC has its own dedicated tab).
    pub const ALL: [CachyOsTrack; 10] = [
        CachyOsTrack::Standard,
        CachyOsTrack::Lts,
        CachyOsTrack::Bore,
        CachyOsTrack::Eevdf,
        CachyOsTrack::Bmq,
        CachyOsTrack::RtBore,
        CachyOsTrack::Hardened,
        CachyOsTrack::Server,
        CachyOsTrack::Deckify,
        CachyOsTrack::Rc,
    ];

    /// Short UI label for this flavor.
    pub const fn label(self) -> &'static str {
        match self {
            CachyOsTrack::Standard => "Standard",
            CachyOsTrack::Lts => "LTS",
            CachyOsTrack::Bore => "BORE",
            CachyOsTrack::Eevdf => "EEVDF",
            CachyOsTrack::Bmq => "BMQ",
            CachyOsTrack::RtBore => "RT-BORE",
            CachyOsTrack::Hardened => "Hardened",
            CachyOsTrack::Server => "Server",
            CachyOsTrack::Deckify => "Deckify",
            CachyOsTrack::Rc => "RC",
            CachyOsTrack::Eac => "EAC",
        }
    }

    /// Plain-English one-line summary for this flavor.
    pub const fn summary(self) -> &'static str {
        match self {
            CachyOsTrack::Standard => {
                "Default CachyOS desktop and gaming kernel (BORE scheduler, Clang LTO)."
            }
            CachyOsTrack::Lts => "Long-Term Support kernel focused on long-lived stability.",
            CachyOsTrack::Bore => {
                "Burst-Oriented Response Enhancer scheduler tuned for interactive responsiveness."
            }
            CachyOsTrack::Eevdf => {
                "Upstream Linux EEVDF scheduler with CachyOS performance patches."
            }
            CachyOsTrack::Bmq => "BitMap Queue scheduler tuned for low-overhead desktop workloads.",
            CachyOsTrack::RtBore => {
                "Real-Time PREEMPT_RT + BORE for low-latency audio and pro workloads."
            }
            CachyOsTrack::Hardened => {
                "Security-hardened kernel with stricter memory and exploit mitigations."
            }
            CachyOsTrack::Server => "Throughput-oriented scheduler tuned for server workloads.",
            CachyOsTrack::Deckify => "Handheld and Steam Deck oriented patches and power tuning.",
            CachyOsTrack::Rc => {
                "Upcoming Linux Release Candidate for testing (no DKMS fallback guarantee)."
            }
            CachyOsTrack::Eac => {
                "Easy Anti-Cheat Linux v2 signed kernel (prebuilt modules only, never MOK-signed)."
            }
        }
    }

    /// Upstream CachyOS Arch package name for this flavor.
    pub const fn package_name(self) -> &'static str {
        match self {
            CachyOsTrack::Standard => "linux-cachyos",
            CachyOsTrack::Lts => "linux-cachyos-lts",
            CachyOsTrack::Bore => "linux-cachyos-bore",
            CachyOsTrack::Eevdf => "linux-cachyos-eevdf",
            CachyOsTrack::Bmq => "linux-cachyos-bmq",
            CachyOsTrack::RtBore => "linux-cachyos-rt-bore",
            CachyOsTrack::Hardened => "linux-cachyos-hardened",
            CachyOsTrack::Server => "linux-cachyos-server",
            CachyOsTrack::Deckify => "linux-cachyos-deckify",
            CachyOsTrack::Rc => "linux-cachyos-rc",
            CachyOsTrack::Eac => "linux-cachyos-eac",
        }
    }

    /// Maps a classified installed kernel flavor string (from `cachyos::classify_kernel`) back to
    /// its matching [`CachyOsTrack`].
    pub fn from_installed_flavor(flavor: &str) -> Option<Self> {
        match flavor {
            "cachyos" => Some(CachyOsTrack::Standard),
            "cachyos-lts" => Some(CachyOsTrack::Lts),
            "cachyos-bore" => Some(CachyOsTrack::Bore),
            "cachyos-eevdf" => Some(CachyOsTrack::Eevdf),
            "cachyos-bmq" => Some(CachyOsTrack::Bmq),
            "cachyos-rt-bore" => Some(CachyOsTrack::RtBore),
            "cachyos-hardened" => Some(CachyOsTrack::Hardened),
            "cachyos-server" => Some(CachyOsTrack::Server),
            "cachyos-deckify" => Some(CachyOsTrack::Deckify),
            "cachyos-rc" => Some(CachyOsTrack::Rc),
            "cachyos-eac" => Some(CachyOsTrack::Eac),
            _ => None,
        }
    }

    /// Converts this UI track choice into the canonical [`cachyos::KernelTrack`].
    pub fn to_core_track(self) -> KernelTrack {
        match self {
            CachyOsTrack::Standard => KernelTrack::Standard,
            CachyOsTrack::Lts => KernelTrack::Lts,
            CachyOsTrack::Rc => KernelTrack::Rc,
            CachyOsTrack::Eac => KernelTrack::Eac,
            CachyOsTrack::Bore => KernelTrack::Variant("bore".to_owned()),
            CachyOsTrack::Eevdf => KernelTrack::Variant("eevdf".to_owned()),
            CachyOsTrack::Bmq => KernelTrack::Variant("bmq".to_owned()),
            CachyOsTrack::RtBore => KernelTrack::Variant("rt-bore".to_owned()),
            CachyOsTrack::Hardened => KernelTrack::Variant("hardened".to_owned()),
            CachyOsTrack::Server => KernelTrack::Variant("server".to_owned()),
            CachyOsTrack::Deckify => KernelTrack::Variant("deckify".to_owned()),
        }
    }
}

/// Live passive CachyOS mirror availability result for a given track and CPU ISA tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachyOsMirrorStatus {
    /// Requested CachyOS kernel track.
    pub track: CachyOsTrack,
    /// Highest-priority repository that returned the newest complete package (e.g. `cachyos-znver4` or fallback `cachyos-v4`).
    pub winning_repo: String,
    /// Upstream package version discovered in the `.db` archive (e.g. `7.3.7-2`).
    pub version: String,
    /// Matched package name (e.g. `linux-cachyos`).
    pub package_name: String,
    /// Mirror `.db` URL that answered.
    pub mirror_url: String,
    /// True when a lower compatible tier (such as `cachyos-v4` on a `znver4` CPU) won because it
    /// carried a strictly newer complete kernel version or the primary tier was unavailable.
    pub fallback_used: bool,
    /// Plain-English explanation of which tier won and why.
    pub selection_reason: String,
}

/// Available GitHub Release update discovered for an installed curated `.deb` or `/opt` bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CuratedAppUpdateInfo {
    /// Curated app identifier matching [`CuratedGitHubUpdateSpec::id`].
    pub id: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Installed Debian or `/opt/norse-apps/*` bundle version.
    pub installed_version: String,
    /// Newer upstream release version discovered on GitHub Releases.
    pub available_version: String,
}

/// Additional non-APT updates discovered passively for already-installed CachyOS kernels,
/// CachyOS NVIDIA Master, and curated apps (Noctalia, GitHub-delivered apps) so "Update now"
/// upgrades everything in one unified operation with no special treatment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnifiedUpdateExtras {
    /// Newer CachyOS kernel available for an already-installed CachyOS track.
    pub cachyos_kernel_update: Option<CachyOsMirrorStatus>,
    /// Newer CachyOS NVIDIA Master driver version available (when `cachyos-nvidia-userspace-norse` is installed).
    pub cachyos_nvidia_update: Option<String>,
    /// Newer Noctalia release available (when Noctalia is installed).
    pub noctalia_update: Option<NoctaliaReleaseInfo>,
    /// Newer pinned Limine bootloader binary version available (when `norse-limine-bin` is installed).
    pub limine_binary_update: Option<String>,
    /// Newer `systemd-boot` signed EFI package available (`systemd-boot-efi-amd64-signed` /
    /// `systemd-boot-cachyos-signed`).
    pub sdboot_efi_update: Option<String>,
    /// Newer GitHub Release versions available for installed curated `.deb`/bundle apps.
    pub curated_app_updates: Vec<CuratedAppUpdateInfo>,
}

impl UnifiedUpdateExtras {
    /// Total count of additional unified updates available outside APT/Flatpak.
    pub fn count(&self) -> usize {
        usize::from(self.cachyos_kernel_update.is_some())
            + usize::from(self.cachyos_nvidia_update.is_some())
            + usize::from(self.noctalia_update.is_some())
            + usize::from(self.limine_binary_update.is_some())
            + usize::from(self.sdboot_efi_update.is_some())
            + self.curated_app_updates.len()
    }

    /// True when no additional updates are pending.
    pub fn is_empty(&self) -> bool {
        self.count() == 0
    }
}

/// Passively probes installed CachyOS kernels, CachyOS NVIDIA Master, and curated Noctalia for
/// updates so they appear alongside APT and Flatpak in the unified "Update now" plan.
pub fn probe_unified_update_extras(
    runner: &dyn CommandRunner,
    cpu_level: Option<CpuLevel>,
    installed_kernels: &[KernelRelease],
    installed_apt_versions: &std::collections::BTreeMap<String, String>,
    gpus: &[PciNvidiaGpu],
    noctalia_installed_version: Option<&str>,
) -> UnifiedUpdateExtras {
    let mut extras = UnifiedUpdateExtras::default();

    // 1. Check installed CachyOS kernel track for a newer upstream release.
    if let Some(level) = cpu_level {
        let mut newest_by_track: Option<(CachyOsTrack, &KernelRelease)> = None;
        for k in installed_kernels {
            if let cachyos::KernelKind::CachyOs(flavor) = cachyos::classify_kernel(k) {
                let Some(track) = CachyOsTrack::from_installed_flavor(&flavor) else {
                    continue;
                };
                let replace = newest_by_track
                    .as_ref()
                    .is_none_or(|(_, prev)| k.compare(prev) == std::cmp::Ordering::Greater);
                if replace {
                    newest_by_track = Some((track, k));
                }
            }
        }
        if let Some((track, installed_k)) = newest_by_track
            && let Ok(status) = probe_cachyos_mirror(runner, level, track)
            && cachyos::really_newer(&status.version, &installed_k.version) == Some(true)
        {
            extras.cachyos_kernel_update = Some(status);
        }

        // 2. Check CachyOS NVIDIA Master when `cachyos-nvidia-userspace-norse` is installed.
        if let Some(installed_nv_ver) = installed_apt_versions.get("cachyos-nvidia-userspace-norse")
            && let RustGuardDriverAdvice::Offer { offer, .. } =
                nvidia::advise_driver_for_hardware(gpus)
            && let Ok(staging) = create_private_temp_staging("unified-nv-probe")
        {
            let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
            if let Ok(indexes) = fetch_all_nvidia_repo_indexes(
                runner,
                &preferred_mirrors,
                level,
                Path::new(DEFAULT_CACHYOS_KEYRING),
                &staging,
            ) && let Ok(catalog) =
                cachyos_mirror::extract_nvidia_suite_descriptors(level, offer.branch, &indexes)
            {
                let cur = installed_nv_ver
                    .split('-')
                    .next()
                    .unwrap_or(installed_nv_ver);
                if debver::compare(&catalog.driver_version, cur)
                    == Some(std::cmp::Ordering::Greater)
                {
                    extras.cachyos_nvidia_update = Some(catalog.driver_version);
                }
            }
            let _ = fs::remove_dir_all(&staging);
        }
    }

    // 3. Check Curated Noctalia when Noctalia is installed.
    if let Some(installed_noc) = noctalia_installed_version
        && let Ok(latest) = noctalia_sync::fetch_latest_noctalia_release()
    {
        let cur = installed_noc
            .trim()
            .trim_start_matches('v')
            .split('-')
            .next()
            .unwrap_or("");
        let lat_str = latest.version.to_string();
        let lat = lat_str.trim().trim_start_matches('v');
        if !lat.is_empty() && debver::compare(lat, cur) == Some(std::cmp::Ordering::Greater) {
            extras.noctalia_update = Some(latest);
        }
    }

    // 4. Check isolated `norse-limine-bin` bootloader binary against pinned target version.
    if let Some(installed_limine) = installed_apt_versions.get(LIMINE_BIN_PACKAGE_NAME) {
        let cur = installed_limine.trim().split('-').next().unwrap_or("");
        if !cur.is_empty()
            && debver::compare(LIMINE_PINNED_VERSION, cur) == Some(std::cmp::Ordering::Greater)
        {
            extras.limine_binary_update = Some(LIMINE_PINNED_VERSION.to_owned());
        }
    }

    // 5. Check signed `systemd-boot` EFI packages (`systemd-boot-efi-amd64-signed` /
    //    `systemd-boot-cachyos-signed`) for newer APT candidates.
    extras.sdboot_efi_update = probe_sdboot_efi_update(runner, installed_apt_versions);

    // 6. Check installed curated GitHub-delivered `.deb`/bundle apps against `/releases/latest`.
    extras.curated_app_updates = probe_curated_github_updates(installed_apt_versions);

    extras
}

fn default_curated_github_cache_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let trimmed = xdg.trim();
        if Path::new(trimmed).is_absolute() {
            return Some(PathBuf::from(trimmed).join("debian-update/github-releases-cache.json"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if Path::new(trimmed).is_absolute() {
            return Some(
                PathBuf::from(trimmed).join(".cache/debian-update/github-releases-cache.json"),
            );
        }
    }
    None
}

fn normalize_curated_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let no_epoch = trimmed.split_once(':').map(|(_, r)| r).unwrap_or(trimmed);
    let no_v = no_epoch
        .strip_prefix('v')
        .or_else(|| no_epoch.strip_prefix('V'))
        .unwrap_or(no_epoch);
    let upstream = no_v.split('-').next().unwrap_or(no_v).trim();
    if upstream.is_empty()
        || !upstream.as_bytes()[0].is_ascii_digit()
        || upstream.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    Some(upstream.to_owned())
}

fn read_github_tag_cache(cache_path: &Path) -> BTreeMap<String, (u64, String)> {
    let Ok(meta) = fs::symlink_metadata(cache_path) else {
        return BTreeMap::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 * 1024 {
        return BTreeMap::new();
    }
    let Ok(raw) = fs::read_to_string(cache_path) else {
        return BTreeMap::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return BTreeMap::new();
    };
    let Some(obj) = val.as_object() else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (repo, entry) in obj {
        if let (Some(ts), Some(tag)) = (
            entry.get("fetched_unix").and_then(|v| v.as_u64()),
            entry.get("tag").and_then(|v| v.as_str()),
        ) {
            out.insert(repo.clone(), (ts, tag.to_owned()));
        }
    }
    out
}

fn write_github_tag_cache(cache_path: &Path, map: &BTreeMap<String, (u64, String)>) {
    let Some(parent) = cache_path.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    if fs::symlink_metadata(cache_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    let mut root = serde_json::Map::new();
    for (repo, (ts, tag)) in map {
        let mut obj = serde_json::Map::new();
        obj.insert("fetched_unix".to_owned(), serde_json::Value::from(*ts));
        obj.insert("tag".to_owned(), serde_json::Value::from(tag.clone()));
        root.insert(repo.clone(), serde_json::Value::Object(obj));
    }
    if let Ok(bytes) = serde_json::to_vec(&serde_json::Value::Object(root)) {
        let tmp = cache_path.with_extension("tmp");
        if fs::write(&tmp, bytes).is_ok() {
            let _ = fs::rename(&tmp, cache_path);
        }
    }
}

fn installed_curated_github_version(
    spec: &CuratedGitHubUpdateSpec,
    installed_apt_versions: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(ver) = installed_apt_versions.get(spec.installed_pkg_name) {
        return Some(ver.clone());
    }
    // Upstream Faugus Launcher .deb uses package name `faugus-launcher`.
    if spec.id == "faugus-launcher"
        && let Some(native_name) = spec.native_apt_pkg_name
        && let Some(ver) = installed_apt_versions.get(native_name)
    {
        return Some(ver.clone());
    }
    None
}

fn fetch_latest_github_tag(
    runner: &dyn CommandRunner,
    spec: &CuratedGitHubUpdateSpec,
) -> Option<String> {
    if validate_https_url_with_hosts(spec.releases_api_url, spec.allowed_hosts).is_err() {
        return None;
    }
    let cmd = Cmd::parsed(CURL_BIN)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            &LACT_MAX_JSON_BYTES.to_string(),
            "--connect-timeout",
            "5",
            "--max-time",
            &CURATED_GITHUB_PROBE_TIMEOUT.as_secs().to_string(),
            "--header",
            "Accept: application/vnd.github+json",
            "--header",
            "User-Agent: debian-update",
            "--",
            spec.releases_api_url,
        ])
        .timeout(CURATED_GITHUB_PROBE_TIMEOUT.saturating_add(Duration::from_secs(4)));
    let out = runner.run(&cmd).ok()?;
    if out.timed_out || !out.success() {
        return None;
    }
    let root: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let tag = root.get("tag_name").and_then(|v| v.as_str())?;
    normalize_curated_version(tag)
}

/// Checks installed `.deb` / `/opt` bundle versions of curated GitHub-delivered apps
/// (`norse-app-mangohud`, `lact`, `heroic`, `faugus-launcher`, `norse-app-lutris`,
/// `norse-app-goverlay`) against their [`CuratedGitHubUpdateSpec`] `/releases/latest` tag,
/// using a 6-hour local cache and failing silently when offline or timed out.
pub fn probe_curated_github_updates(
    installed_apt_versions: &BTreeMap<String, String>,
) -> Vec<CuratedAppUpdateInfo> {
    let cache_path = default_curated_github_cache_path();
    probe_curated_github_updates_with_runner(
        &SystemRunner,
        installed_apt_versions,
        cache_path.as_deref(),
    )
}

/// Testable runner + cache-path variant of [`probe_curated_github_updates`].
pub fn probe_curated_github_updates_with_runner(
    runner: &dyn CommandRunner,
    installed_apt_versions: &BTreeMap<String, String>,
    cache_path: Option<&Path>,
) -> Vec<CuratedAppUpdateInfo> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut cache = cache_path.map(read_github_tag_cache).unwrap_or_default();
    let mut cache_dirty = false;
    let mut updates = Vec::new();

    for spec in curated_apps::curated_github_update_specs() {
        if !matches!(
            spec.id,
            "mangohud" | "lact" | "heroic" | "faugus-launcher" | "lutris" | "goverlay"
        ) {
            continue;
        }
        let Some(installed_raw) = installed_curated_github_version(spec, installed_apt_versions)
        else {
            continue;
        };
        let Some(installed_clean) = normalize_curated_version(&installed_raw) else {
            continue;
        };

        let cached_tag = cache.get(spec.github_repo).and_then(|(ts, tag)| {
            (now_secs.saturating_sub(*ts) < CURATED_GITHUB_CACHE_TTL_SECS)
                .then(|| normalize_curated_version(tag))
                .flatten()
        });
        let latest_clean = if let Some(tag) = cached_tag {
            tag
        } else if let Some(tag) = fetch_latest_github_tag(runner, spec) {
            cache.insert(spec.github_repo.to_owned(), (now_secs, tag.clone()));
            cache_dirty = true;
            tag
        } else {
            continue;
        };

        if debver::compare(&latest_clean, &installed_clean) == Some(std::cmp::Ordering::Greater) {
            updates.push(CuratedAppUpdateInfo {
                id: spec.id.to_owned(),
                display_name: spec.display_name.to_owned(),
                installed_version: installed_raw,
                available_version: latest_clean,
            });
        }
    }

    if cache_dirty && let Some(path) = cache_path {
        write_github_tag_cache(path, &cache);
    }

    updates
}

/// Passively checks whether an installed signed `systemd-boot` EFI package
/// (`systemd-boot-efi-amd64-signed` or `systemd-boot-cachyos-signed`) has a newer APT candidate.
pub fn probe_sdboot_efi_update(
    runner: &dyn CommandRunner,
    installed_apt_versions: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    for pkg in [
        "systemd-boot-efi-amd64-signed",
        "systemd-boot-cachyos-signed",
    ] {
        let Some(installed_ver) = installed_apt_versions.get(pkg) else {
            continue;
        };
        let cmd = Cmd::parsed(APT_CACHE_BIN)
            .args(["policy", pkg])
            .timeout(Duration::from_secs(5));
        let Ok(out) = runner.run(&cmd) else {
            continue;
        };
        if !out.success() || out.timed_out {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let candidate = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("Candidate:"))
            .map(str::trim)
            .filter(|v| !v.is_empty() && *v != "(none)");
        if let Some(cand) = candidate
            && debver::compare(cand, installed_ver.trim()) == Some(std::cmp::Ordering::Greater)
        {
            return Some(format!("{pkg} {cand}"));
        }
    }
    None
}

/// One row parsed from [`debian_update_core::flatpak::search`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlatpakSearchHit {
    pub name: String,
    pub description: String,
    pub app_id: String,
    pub version: String,
    pub branch: String,
    pub remotes: String,
}

/// One Debian package hit parsed from `apt-cache search`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AptSearchHit {
    pub package: String,
    pub summary: String,
    pub installed: bool,
}

impl From<FlatpakSearchEntry> for FlatpakSearchHit {
    fn from(entry: FlatpakSearchEntry) -> Self {
        Self {
            name: entry.name,
            description: entry.description,
            app_id: entry.application,
            version: entry.version,
            branch: entry.branch,
            remotes: entry.remotes,
        }
    }
}

// ------------------------------------------------------------------ helper classification & gates

/// Classified exit status of a `pkexec /usr/libexec/debian-update-helper` invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperExitKind {
    /// Helper exited with status 0.
    Succeeded,
    /// User dismissed or declined the Polkit authentication dialog (`pkexec` exit 126/127).
    PolkitDismissed,
    /// Request refused cleanly because an execution gate is closed.
    GateClosed(String),
    /// Helper failed with a non-zero exit code or spawn/validation error.
    Failed { code: Option<i32>, message: String },
}

/// Complete outcome of running a [`HelperRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperRunOutcome {
    pub verb: HelperVerb,
    pub exit: HelperExitKind,
    pub events: Vec<Event>,
    pub stderr: String,
}

fn live_gate_root() -> SysRoot {
    #[cfg(test)]
    {
        SysRoot::at(PathBuf::from("/nonexistent-debian-update-test-gate-root"))
    }
    #[cfg(not(test))]
    {
        SysRoot::real()
    }
}

/// Returns `true` when `verb` is permitted either by compile-time gate constants or by a valid
/// root-owned `/etc/debian-update/drill` entry on `root` for today.
pub fn is_helper_verb_open(verb: HelperVerb, root: &SysRoot) -> bool {
    if helper::verb_gate_open(verb) {
        return true;
    }
    let group = helper::group_for_verb(verb);
    gates::decide(group, gates::Context::Explicit, || {
        gates::read_drill(root, gates::Day::today())
    })
    .open
}

/// Plain-English explanation returned when a privileged helper verb is gated closed.
pub fn gate_closed_message(verb: HelperVerb) -> String {
    let group = helper::group_for_verb(verb).name();
    format!(
        "Action '{}' is validated and ready, but privileged execution is currently in read-only mode (gate '{}' is closed; open via /etc/debian-update/drill for live drills).",
        verb.as_str(),
        group
    )
}

/// Validates `req` through [`helper::to_argv`] and constructs the `pkexec` command.
pub fn build_pkexec_helper_cmd(req: &HelperRequest) -> Result<Cmd, HelperError> {
    let argv = helper::to_argv(req)?;
    let mut cmd = Cmd::parsed(PKEXEC_BIN).arg(HELPER_BIN).args(argv);
    for (k, v) in SANITIZED_ENV {
        cmd = cmd.env(k, v);
    }
    Ok(cmd)
}

/// Parses one JSONL progress event emitted by `/usr/libexec/debian-update-helper`.
pub fn parse_helper_jsonl_line(line: &str) -> Result<Event, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("empty JSONL line".to_owned());
    }
    let val: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON: {e}"))?;
    jsonl::decode(&val).map_err(|e| e.to_string())
}

/// Classifies `pkexec` / helper exit status and stderr without panicking on polkit dismiss or
/// closed gates.
pub fn classify_pkexec_exit(code: Option<i32>, stderr: &str) -> HelperExitKind {
    let trimmed = stderr.trim();
    if code == Some(0) {
        return HelperExitKind::Succeeded;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(code, Some(126) | Some(127))
        || lower.contains("dismissed")
        || lower.contains("not authorized")
        || lower.contains("authentication agent")
    {
        return HelperExitKind::PolkitDismissed;
    }
    if code == Some(3)
        || lower.contains("gate")
        || lower.contains("read-only")
        || lower.contains("helper_exec_open")
        || lower.contains("closed until")
    {
        let reason = if trimmed.is_empty() {
            "Privileged execution gate is currently closed.".to_owned()
        } else {
            trimmed.to_owned()
        };
        return HelperExitKind::GateClosed(reason);
    }
    let message = if trimmed.is_empty() {
        match code {
            Some(c) => format!("Privileged helper exited with status {c}."),
            None => "Privileged helper terminated by signal.".to_owned(),
        }
    } else {
        trimmed.to_owned()
    };
    HelperExitKind::Failed { code, message }
}

/// Synchronous testable helper runner over [`CommandRunner`].
///
/// Validates `req` with [`helper::to_argv`] first; when `respect_gate` is `true` and the helper
/// gate (compile-time constant + `/etc/debian-update/drill`) is closed, returns
/// [`HelperExitKind::GateClosed`] without spawning.
pub fn run_helper_sync(
    runner: &dyn CommandRunner,
    req: &HelperRequest,
    respect_gate: bool,
) -> HelperRunOutcome {
    let verb = req.verb();
    let cmd = match build_pkexec_helper_cmd(req) {
        Ok(c) => c,
        Err(err) => {
            return HelperRunOutcome {
                verb,
                exit: HelperExitKind::Failed {
                    code: None,
                    message: err.to_string(),
                },
                events: Vec::new(),
                stderr: err.to_string(),
            };
        }
    };

    if respect_gate && !is_helper_verb_open(verb, &live_gate_root()) {
        let msg = gate_closed_message(verb);
        return HelperRunOutcome {
            verb,
            exit: HelperExitKind::GateClosed(msg.clone()),
            events: Vec::new(),
            stderr: msg,
        };
    }

    match runner.run(&cmd) {
        Ok(out) => {
            let stdout = out.stdout_text();
            let stderr = out.stderr_text();
            let mut events = Vec::new();
            for line in stdout.lines() {
                if let Ok(ev) = parse_helper_jsonl_line(line) {
                    events.push(ev);
                }
            }
            let exit = if out.timed_out {
                HelperExitKind::Failed {
                    code: out.code,
                    message: "Privileged helper timed out.".to_owned(),
                }
            } else {
                classify_pkexec_exit(out.code, &stderr)
            };
            HelperRunOutcome {
                verb,
                exit,
                events,
                stderr,
            }
        }
        Err(err) => HelperRunOutcome {
            verb,
            exit: HelperExitKind::Failed {
                code: None,
                message: format!("Could not launch privileged helper: {err}"),
            },
            events: Vec::new(),
            stderr: err.to_string(),
        },
    }
}

fn run_helper_streaming(
    req: &HelperRequest,
    tx: &Sender<ActionEvent>,
    active_pid: &Arc<Mutex<Option<u32>>>,
    cancel_flag: &Arc<AtomicBool>,
) -> HelperRunOutcome {
    let verb = req.verb();
    let argv = match helper::to_argv(req) {
        Ok(a) => a,
        Err(err) => {
            return HelperRunOutcome {
                verb,
                exit: HelperExitKind::Failed {
                    code: None,
                    message: err.to_string(),
                },
                events: Vec::new(),
                stderr: err.to_string(),
            };
        }
    };

    if !is_helper_verb_open(verb, &SysRoot::real()) {
        let msg = gate_closed_message(verb);
        return HelperRunOutcome {
            verb,
            exit: HelperExitKind::GateClosed(msg.clone()),
            events: Vec::new(),
            stderr: msg,
        };
    }

    let mut command = Command::new(PKEXEC_BIN);
    command.arg(HELPER_BIN).args(&argv);
    for (k, v) in SANITIZED_ENV {
        command.env(k, v);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(err) => {
            return HelperRunOutcome {
                verb,
                exit: HelperExitKind::Failed {
                    code: None,
                    message: format!("Could not start {PKEXEC_BIN}: {err}"),
                },
                events: Vec::new(),
                stderr: err.to_string(),
            };
        }
    };

    if let Ok(mut guard) = active_pid.lock() {
        *guard = Some(child.id());
    }

    let mut events = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(ev) = parse_helper_jsonl_line(&line) {
                let _ = tx.send(ActionEvent::HelperProgress(ev.clone()));
                events.push(ev);
            }
        }
    }

    let mut stderr = String::new();
    if let Some(mut err_pipe) = child.stderr.take() {
        let _ = err_pipe.read_to_string(&mut stderr);
    }

    let status_code = child.wait().ok().and_then(|s| s.code());
    if let Ok(mut guard) = active_pid.lock() {
        *guard = None;
    }

    if cancel_flag.load(Ordering::Relaxed) {
        return HelperRunOutcome {
            verb,
            exit: HelperExitKind::PolkitDismissed,
            events,
            stderr: "Update cancelled by user.".to_owned(),
        };
    }

    let exit = classify_pkexec_exit(status_code, &stderr);
    HelperRunOutcome {
        verb,
        exit,
        events,
        stderr,
    }
}

// ------------------------------------------------------------------ Flatpak (--system only)

/// Executes a Flatpak search via [`debian_update_core::flatpak::search`].
pub fn run_flatpak_search(
    runner: &dyn CommandRunner,
    query: &str,
) -> Result<Vec<FlatpakSearchHit>, String> {
    let entries = flatpak::search(runner, query).map_err(|e| e.to_string())?;
    let mut seen = BTreeSet::new();
    let mut hits = Vec::new();
    for entry in entries {
        if seen.insert(entry.application.clone()) {
            hits.push(FlatpakSearchHit::from(entry));
            if hits.len() >= MAX_FLATPAK_HITS {
                break;
            }
        }
    }
    Ok(hits)
}

/// Executes a system-wide Flatpak installation (`--system`) via
/// [`debian_update_core::flatpak::install_system`].
pub fn run_flatpak_install(runner: &dyn CommandRunner, app_id: &str) -> Result<String, String> {
    let _ = flatpak::install_system(runner, "flathub", app_id).map_err(|e| e.to_string())?;
    Ok(format!("Installed {app_id} system-wide (--system)."))
}

/// Executes a system-wide Flatpak update (`--system`) via
/// [`debian_update_core::flatpak::update_system`].
pub fn run_flatpak_update_all(runner: &dyn CommandRunner) -> Result<String, String> {
    let _ = flatpak::update_system(runner, None).map_err(|e| e.to_string())?;
    Ok("Updated all system-wide Flatpak applications (--system).".to_owned())
}

/// Executes a system-wide Flatpak uninstall (`--system`) via
/// [`debian_update_core::flatpak::uninstall_system`].
pub fn run_flatpak_uninstall(runner: &dyn CommandRunner, app_id: &str) -> Result<String, String> {
    let _ = flatpak::uninstall_system(runner, app_id).map_err(|e| e.to_string())?;
    Ok(format!("Removed {app_id} from system Flatpaks (--system)."))
}

// ------------------------------------------------------------------ APT Search (read-only)

/// Executes a read-only Debian APT catalog search via `/usr/bin/apt-cache search -- <query>`.
/// Ranks exact and prefix package-name matches first, marks installed packages via `dpkg`,
/// and caps results at [`MAX_APT_HITS`].
pub fn run_apt_search(
    runner: &dyn CommandRunner,
    query: &str,
) -> Result<Vec<AptSearchHit>, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("Enter a search term to search Debian APT packages.".to_owned());
    }
    if trimmed.starts_with('-')
        || trimmed.len() > 128
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("Invalid search term for APT search.".to_owned());
    }

    let cmd = Cmd::parsed(APT_CACHE_BIN)
        .args(["search", "--", trimmed])
        .timeout(APT_SEARCH_TIMEOUT);
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("Could not run apt-cache search: {e}"))?;
    if out.timed_out {
        return Err("APT search timed out.".to_owned());
    }
    if !out.success() {
        let err = out.stderr_text();
        let detail = err.trim();
        return Err(if detail.is_empty() {
            "APT search failed.".to_owned()
        } else {
            format!("APT search failed: {detail}")
        });
    }

    let installed_set: BTreeSet<String> = dpkg::installed(runner)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.is_installed())
        .map(|p| p.name)
        .collect();

    let needle = trimmed.to_ascii_lowercase();
    let mut ranked: Vec<(u8, AptSearchHit)> = Vec::new();
    let mut seen = BTreeSet::new();
    for line in out.stdout_text().lines() {
        let Some((pkg_raw, summary_raw)) = line.split_once(" - ") else {
            continue;
        };
        let package = pkg_raw.trim();
        if package.is_empty() || !seen.insert(package.to_owned()) {
            continue;
        }
        let summary = summary_raw.trim().to_owned();
        let pkg_lower = package.to_ascii_lowercase();
        let tier = if pkg_lower == needle {
            0
        } else if pkg_lower.starts_with(&needle) {
            1
        } else if pkg_lower.contains(&needle) {
            2
        } else {
            3
        };
        let installed = installed_set.contains(package);
        ranked.push((
            tier,
            AptSearchHit {
                package: package.to_owned(),
                summary,
                installed,
            },
        ));
    }

    ranked.sort_by(|(t_a, a), (t_b, b)| t_a.cmp(t_b).then_with(|| a.package.cmp(&b.package)));
    ranked.truncate(MAX_APT_HITS);
    Ok(ranked.into_iter().map(|(_, hit)| hit).collect())
}

// ------------------------------------------------------------------ User Tweaks

/// Applies an unprivileged [`tweaks::TweakScope::User`] tweak (`PipewireQuantum`,
/// `ShaderDiskCache`) under `home` by delegating directly to
/// [`debian_update_core::tweaks::apply_user_tweak`].
pub fn apply_user_tweak(home: &Path, id: TweakId) -> Result<tweaks::TweakStatus, String> {
    tweaks::apply_user_tweak(&SysRoot::real(), home, id)
}

/// Reverts an unprivileged [`tweaks::TweakScope::User`] tweak under `home` by delegating directly
/// to [`debian_update_core::tweaks::revert_user_tweak`].
pub fn revert_user_tweak(home: &Path, id: TweakId) -> Result<tweaks::TweakStatus, String> {
    tweaks::revert_user_tweak(&SysRoot::real(), home, id)
}

// ------------------------------------------------------------------ Allowlisted User Doctor Fixes

/// Builds an allowlisted unprivileged `systemctl --user` repair command for a Doctor finding ID.
/// Never accepts arbitrary commands or shell strings.
pub fn build_user_doctor_fix_cmd(finding_id: &str) -> Result<Cmd, String> {
    match finding_id.trim() {
        "desktop.sound" => Ok(Cmd::parsed(SYSTEMCTL_BIN)
            .args([
                "--user",
                "restart",
                "pipewire.service",
                "wireplumber.service",
            ])
            .timeout(SYSTEMCTL_TIMEOUT)),
        "desktop.pipewire" => Ok(Cmd::parsed(SYSTEMCTL_BIN)
            .args([
                "--user",
                "restart",
                "pipewire.service",
                "pipewire-pulse.service",
            ])
            .timeout(SYSTEMCTL_TIMEOUT)),
        "desktop.portal" => Ok(Cmd::parsed(SYSTEMCTL_BIN)
            .args(["--user", "restart", "xdg-desktop-portal.service"])
            .timeout(SYSTEMCTL_TIMEOUT)),
        other => Err(format!(
            "No allowlisted unprivileged fix is registered for finding '{other}'."
        )),
    }
}

/// Runs an allowlisted unprivileged Doctor fix via `runner`.
pub fn run_user_doctor_fix(runner: &dyn CommandRunner, finding_id: &str) -> Result<String, String> {
    let cmd = build_user_doctor_fix_cmd(finding_id)?;
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("Could not run user repair for {finding_id}: {e}"))?;
    if out.timed_out {
        return Err(format!("User repair for {finding_id} timed out."));
    }
    if !out.success() {
        let err = out.stderr_text();
        let msg = err.trim();
        return Err(if msg.is_empty() {
            format!("User repair for {finding_id} failed.")
        } else {
            msg.to_owned()
        });
    }
    Ok(format!("Completed user service repair for {finding_id}."))
}

/// Builds a read-only `systemctl status --no-pager -- <unit>` command for Doctor -> Services.
pub fn build_inspect_service_cmd(unit: &str) -> Result<Cmd, String> {
    let trimmed = unit.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.len() > 256
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@'))
    {
        return Err(format!("Invalid systemd unit name: {trimmed:?}"));
    }
    Ok(Cmd::parsed(SYSTEMCTL_BIN)
        .args(["status", "--no-pager", "--", trimmed])
        .timeout(SYSTEMCTL_TIMEOUT))
}

/// Runs read-only `systemctl status` for a service unit.
pub fn run_inspect_service(runner: &dyn CommandRunner, unit: &str) -> Result<String, String> {
    let cmd = build_inspect_service_cmd(unit)?;
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("Could not inspect service {unit}: {e}"))?;
    let stdout = out.stdout_text();
    let stderr = out.stderr_text();
    let body = if !stdout.trim().is_empty() {
        stdout
    } else if !stderr.trim().is_empty() {
        stderr
    } else {
        format!("No status output available for {unit}.")
    };
    let truncated: String = body.lines().take(24).collect::<Vec<_>>().join("\n");
    Ok(truncated)
}

// ------------------------------------------------------------------ AppImage operations (core delegation)

fn derive_appimage_display_name(source: &Path) -> Result<String, String> {
    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AppImage path has an invalid filename.".to_owned())?;
    Ok(stem.to_owned())
}

/// Installs an `.AppImage` into `home/Applications/` by delegating directly to
/// [`debian_update_core::appimage::install_appimage`].
pub fn install_appimage_from_path(home: &Path, source: &Path) -> Result<PathBuf, String> {
    let display_name = derive_appimage_display_name(source)?;
    let installed = appimage::install_appimage(source, home, &display_name)?;
    Ok(installed.appimage_path)
}

/// Rolls back an AppImage to its `<path>.prev` backup by delegating directly to
/// [`debian_update_core::appimage::rollback_appimage`].
pub fn rollback_appimage(app: &DiscoveredAppImage) -> Result<PathBuf, String> {
    appimage::rollback_appimage(app)?;
    Ok(app.path.clone())
}

/// Non-destructively adopts an external Gear Lever / AM/AppMan AppImage via
/// [`debian_update_core::appimage::takeover_external_manager`] (creating a `.desktop.bak`
/// backup), or installs an unmanaged AppImage into `~/Applications`.
pub fn adopt_appimage(home: &Path, app: &DiscoveredAppImage) -> Result<String, String> {
    match app.manager {
        ExternalManager::GearLever | ExternalManager::AppMan => {
            let backup = appimage::takeover_external_manager(app, home)?;
            Ok(format!(
                "Adopted {} into debian-update management (original desktop file backed up at {}).",
                app.path.display(),
                backup.display()
            ))
        }
        ExternalManager::DebianUpdate => Ok(format!(
            "{} is already managed by debian-update.",
            app.path.display()
        )),
        ExternalManager::Unmanaged => {
            let installed = install_appimage_from_path(home, &app.path)?;
            Ok(format!(
                "Installed and managed AppImage at {}.",
                installed.display()
            ))
        }
    }
}

/// Checks upstream HTTPS update metadata across `apps` via
/// [`debian_update_core::appimage::check_appimage_update`].
pub fn check_appimage_updates(
    runner: &dyn CommandRunner,
    apps: &[DiscoveredAppImage],
) -> Result<String, String> {
    if apps.is_empty() {
        return Ok("No AppImages found to check for updates.".to_owned());
    }

    let mut available: Vec<(String, AppImageUpdate)> = Vec::new();
    let mut up_to_date = 0usize;
    let mut skipped_no_channel = 0usize;
    let mut errors = Vec::new();

    for app in apps {
        let name = app
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("AppImage")
            .to_owned();
        match &app.update_source {
            UpdateSource::GhReleasesZsync { .. } | UpdateSource::ElectronUpdater { .. } => {
                match appimage::check_appimage_update(runner, app) {
                    Ok(Some(upd)) => available.push((name, upd)),
                    Ok(None) => up_to_date += 1,
                    Err(e) => errors.push(format!("{name}: {e}")),
                }
            }
            UpdateSource::Zsync { .. } | UpdateSource::None | UpdateSource::Unsupported(_) => {
                skipped_no_channel += 1;
            }
        }
    }

    if !available.is_empty() {
        let list: Vec<String> = available
            .iter()
            .map(|(n, u)| format!("{n} -> {} ({:?})", u.new_version, u.verification_tier))
            .collect();
        let gate_note = if APPIMAGE_UPDATE_OPEN {
            "Ready to apply verified atomic swap."
        } else {
            "Automatic binary swap is in read-only mode (APPIMAGE_UPDATE_OPEN is closed)."
        };
        return Ok(format!(
            "Found {} verified AppImage update(s): {}. {gate_note}",
            available.len(),
            list.join(", ")
        ));
    }

    if !errors.is_empty() && up_to_date == 0 {
        return Err(errors.join("; "));
    }

    Ok(format!(
        "Checked {} AppImage(s): {} up to date, {} without verifiable HTTPS update metadata{}.",
        apps.len(),
        up_to_date,
        skipped_no_channel,
        if errors.is_empty() {
            String::new()
        } else {
            format!(", {} check error(s)", errors.len())
        }
    ))
}

/// Atomically applies a SHA-256 verified AppImage update by delegating to
/// [`debian_update_core::appimage::apply_appimage_update_atomic`], respecting
/// [`APPIMAGE_UPDATE_OPEN`] when `respect_gate` is `true`.
pub fn apply_verified_appimage_update(
    app: &DiscoveredAppImage,
    downloaded_file: &Path,
    expected_sha256_hex: &str,
    respect_gate: bool,
) -> Result<PathBuf, String> {
    if respect_gate && !APPIMAGE_UPDATE_OPEN {
        return Err(
            "AppImage binary swap is currently in read-only mode (APPIMAGE_UPDATE_OPEN is closed)."
                .to_owned(),
        );
    }
    appimage::apply_appimage_update_atomic(app, downloaded_file, expected_sha256_hex)
}

/// Downloads, SHA256SUMS-verifies, and installs Norse Vecpixel as an unprivileged user AppImage
/// into `~/Applications/Norse Vecpixel.AppImage` with its bundled official icon and
/// `no.norsesoftware.norsevecpixel.desktop` integration.
pub fn install_norse_vecpixel(runner: &dyn CommandRunner, home: &Path) -> Result<String, String> {
    let upd = appimage::fetch_github_appimage_release(
        runner,
        appimage::NORSE_VECPIXEL_REPO_OWNER,
        appimage::NORSE_VECPIXEL_REPO_NAME,
        "latest",
        appimage::NORSE_VECPIXEL_ASSET_PATTERN,
        None,
    )?
    .ok_or_else(|| "No Norse Vecpixel AppImage release found on GitHub.".to_owned())?;

    let expected_sha256 = upd
        .expected_sha256
        .as_deref()
        .ok_or_else(|| "Norse Vecpixel release is missing a verified SHA-256 digest.".to_owned())?;

    let staging_dir = std::env::temp_dir().join(format!(
        "debian-update-norsevecpixel-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&staging_dir);
    fs::create_dir_all(&staging_dir)
        .map_err(|e| format!("cannot create staging directory: {e}"))?;
    let staged_appimage = staging_dir.join("NorseVecpixel.AppImage");
    let staged_str = staged_appimage
        .to_str()
        .ok_or_else(|| "staging path is not valid UTF-8".to_owned())?;

    let dl_cmd = Cmd::parsed(appimage::CURL_BIN)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--output",
            staged_str,
            "--",
            &upd.download_url,
        ])
        .timeout(Duration::from_secs(300));
    let out = runner
        .run(&dl_cmd)
        .map_err(|e| format!("failed to run curl for Norse Vecpixel download: {e}"))?;
    if out.timed_out {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err("Norse Vecpixel AppImage download timed out.".to_owned());
    }
    if !out.success() {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(format!(
            "Norse Vecpixel download failed (exit {:?}): {}",
            out.code,
            out.stderr_text().trim()
        ));
    }

    let dl_file = fs::File::open(&staged_appimage)
        .map_err(|e| format!("cannot open downloaded AppImage: {e}"))?;
    let (actual_sha256, _) =
        debian_update_core::extrepo::sha256_hex_reader(dl_file, 2 * 1024 * 1024 * 1024)
            .map_err(|e| format!("SHA-256 hashing failed: {e}"))?;
    if actual_sha256 != expected_sha256 {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(format!(
            "SHA-256 mismatch for Norse Vecpixel {}: expected {expected_sha256}, got {actual_sha256}",
            upd.new_version
        ));
    }

    let _ = appimage::install_user_app_icon(
        home,
        appimage::NORSE_VECPIXEL_ICON_NAME,
        crate::app_icons::NORSE_VECPIXEL_ICON_PNG,
    )?;

    let installed = appimage::install_appimage_with_meta(
        &staged_appimage,
        home,
        "Norse Vecpixel",
        &appimage::AppImageInstallMeta {
            overwrite_unmanaged: false,
            desktop_file_name: Some(appimage::NORSE_VECPIXEL_DESKTOP_ID),
            icon: Some(appimage::NORSE_VECPIXEL_ICON_NAME),
            source_override: Some("github:Norse-Software/NorseVecPixel"),
            asset_override: Some(appimage::NORSE_VECPIXEL_ASSET_PATTERN),
            release: Some(&upd.new_version),
        },
    );
    let _ = fs::remove_dir_all(&staging_dir);
    let installed = installed?;
    Ok(format!(
        "Installed Norse Vecpixel {} to {} (desktop entry {}).",
        upd.new_version,
        installed.appimage_path.display(),
        installed.desktop_entry_path.display()
    ))
}

/// Removes a managed curated AppImage (such as Norse Vecpixel) and its desktop entry.
pub fn remove_curated_appimage(home: &Path, desktop_id: &str) -> Result<String, String> {
    appimage::remove_managed_appimage(home, desktop_id)?;
    Ok(format!("Removed managed AppImage ({desktop_id})."))
}

// ------------------------------------------------------------------ Hyprland + Noctalia $HOME config

fn refuse_symlink_if_present(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "Refusing to write or remove symlink at {}",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot inspect {}: {e}", path.display())),
    }
}

fn atomic_write_regular_file(path: &Path, content: &str) -> Result<(), String> {
    refuse_symlink_if_present(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| format!("Invalid target path without parent: {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("Cannot create directory {}: {e}", parent.display()))?;
    refuse_symlink_if_present(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid target filename: {}", path.display()))?;
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.du-tmp.{}.{seq}", std::process::id()));
    refuse_symlink_if_present(&tmp_path)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create temporary file {}: {e}", tmp_path.display()))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("Cannot write temporary file {}: {e}", tmp_path.display()))?;
    let _ = f.sync_all();
    drop(f);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Cannot move {} into place: {e}", path.display())
    })?;
    Ok(())
}

fn detect_system_keyboard_layout() -> String {
    let Ok(raw) = fs::read_to_string("/etc/default/keyboard") else {
        return "us".to_owned();
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("XKBLAYOUT=") {
            let layout = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !layout.is_empty()
                && layout.len() <= 32
                && layout
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b','))
            {
                return layout.to_owned();
            }
        }
    }
    "us".to_owned()
}

fn pick_discovered_terminal(discovered: &[String]) -> String {
    const CANDIDATES: &[(&str, &str)] = &[
        ("org.kde.konsole", "konsole"),
        ("konsole", "konsole"),
        ("kitty", "kitty"),
        ("foot", "foot"),
        ("alacritty", "alacritty"),
    ];
    for &(desktop_id, bin) in CANDIDATES {
        if discovered.iter().any(|id| id == desktop_id) {
            return bin.to_owned();
        }
    }
    "kitty".to_owned()
}

fn pick_discovered_file_manager(discovered: &[String]) -> String {
    const CANDIDATES: &[(&str, &str)] = &[
        ("org.kde.dolphin", "dolphin"),
        ("dolphin", "dolphin"),
        ("org.gnome.Nautilus", "nautilus"),
        ("thunar", "thunar"),
    ];
    for &(desktop_id, bin) in CANDIDATES {
        if discovered.iter().any(|id| id == desktop_id) {
            return bin.to_owned();
        }
    }
    "dolphin".to_owned()
}

fn render_lua_cursor_dropin(theme: &str, size_px: u16) -> String {
    format!(
        "\
{header}
-- Opt-in Hyprcursor and XCursor theme module for Hyprland 0.57+ Lua sessions.

hl.env(\"XCURSOR_THEME\", \"{theme}\")
hl.env(\"XCURSOR_SIZE\", \"{size_px}\")
hl.env(\"HYPRCURSOR_THEME\", \"{theme}\")
hl.env(\"HYPRCURSOR_SIZE\", \"{size_px}\")
",
        header = curated::MANAGED_HEADER_LUA,
    )
}

/// Renders the canonical Hyprland + Noctalia v5 + Norse Cursor Type 1 user config bundle via
/// [`curated::render_hyprland_templates_with_cursor`] and [`curated::render_noctalia_config`].
pub fn render_hyprland_user_configs(
    gpu: &GpuProfile,
    discovered_desktop_ids: &[String],
) -> Result<Vec<RenderedConfigFile>, String> {
    render_hyprland_user_configs_for_distro(
        gpu,
        discovered_desktop_ids,
        DistroKind::Debian,
        HyprConfigStyle::Lua,
    )
}

/// Distro- and Hyprland-version-aware variant of [`render_hyprland_user_configs`].
///
/// * Uses `style` (`HyprConfigStyle::Conf` for Hyprland `< 0.55.0` such as Ubuntu 26.04 `0.53.3`,
///   `HyprConfigStyle::Lua` for `>= 0.55.0`).
/// * Emits `hypr/modules/debian-update-cursor.lua` only for `HyprConfigStyle::Lua`; for
///   `HyprConfigStyle::Conf`, sources `hypr/debian-update-cursor.conf` and injects `hyprctl setcursor`
///   into `hypr/hyprland.conf`.
/// * Renders `fastfetch/config.jsonc` via [`curated::render_fastfetch_config_for_distro`].
pub fn render_hyprland_user_configs_for_distro(
    gpu: &GpuProfile,
    discovered_desktop_ids: &[String],
    distro: DistroKind,
    style: HyprConfigStyle,
) -> Result<Vec<RenderedConfigFile>, String> {
    let hw_options = HyprlandHardwareOptions {
        gpu: gpu.clone(),
        style,
        nvidia_vaapi_driver_installed: matches!(gpu, GpuProfile::SingleNvidia),
        glx_needs_nvidia_vendor_override: false,
        pre_turing_nvidia: false,
        hybrid_dgpu_has_connected_outputs: false,
    };
    let template_cfg = HyprlandTemplateConfig {
        hw_options,
        chassis: ChassisProfile::DesktopOled,
        kb_layout: detect_system_keyboard_layout(),
        terminal: pick_discovered_terminal(discovered_desktop_ids),
        file_manager: pick_discovered_file_manager(discovered_desktop_ids),
        use_hyprpaper: false,
    };
    let cursor_opts = HyprlandCursorOptions {
        cursor_theme: Some(NORSE_CURSOR_THEME_ID.to_owned()),
        xcursor_size: 24,
        hyprcursor_size: 24,
    };
    let mut files = curated::render_hyprland_templates_with_cursor(&template_cfg, &cursor_opts)?;
    match style {
        HyprConfigStyle::Lua => {
            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/debian-update-cursor.lua".to_owned(),
                content: render_lua_cursor_dropin(NORSE_CURSOR_THEME_ID, 24),
                managed: true,
            });
        }
        HyprConfigStyle::Conf => {
            if let Some(conf) = files
                .iter_mut()
                .find(|f| f.rel_path == "hypr/hyprland.conf")
            {
                let cursor_source = "source = ~/.config/hypr/debian-update-cursor.conf";
                if !conf.content.contains(cursor_source) {
                    conf.content = conf.content.replacen(
                        "source = ~/.config/hypr/monitors.conf\n",
                        &format!("source = ~/.config/hypr/monitors.conf\n{cursor_source}\n"),
                        1,
                    );
                }
                let cursor_exec = format!(
                    "exec-once = sh -c 'command -v hyprctl >/dev/null 2>&1 && hyprctl setcursor {NORSE_CURSOR_THEME_ID} 24 || true'"
                );
                if !conf.content.contains("hyprctl setcursor") {
                    conf.content = conf.content.replacen(
                        "exec-once = debian-update-tray\n",
                        &format!("{cursor_exec}\nexec-once = debian-update-tray\n"),
                        1,
                    );
                }
            }
        }
    }
    let noctalia_toml = curated::render_noctalia_config(&NoctaliaConfigOptions {
        logo_path: curated::noctalia_logo_path_for_distro(distro, &SysRoot::real()),
        prefer_kde_terminal: matches!(distro, DistroKind::Kubuntu),
        discovered_desktop_ids: discovered_desktop_ids.to_vec(),
        ..NoctaliaConfigOptions::default()
    });
    files.push(RenderedConfigFile {
        rel_path: "noctalia/config.toml".to_owned(),
        content: noctalia_toml,
        managed: true,
    });
    files.push(RenderedConfigFile {
        rel_path: "fastfetch/config.jsonc".to_owned(),
        content: curated::render_fastfetch_config_for_distro(distro),
        managed: true,
    });
    Ok(files)
}

// ------------------------------------------------------------------ Noctalia v5 chroot .deb build & 1-flow install

/// Verified output of running `build-noctalia-deb.sh` unprivileged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltNoctaliaDeb {
    /// Absolute path to the locally built `noctalia_<ver>-1~norse1_<arch>.deb`.
    pub deb_path: PathBuf,
    /// Verified 64-character lowercase SHA-256 digest of `deb_path`.
    pub sha256: String,
    /// Noctalia v5 version that was built.
    pub version: String,
}

fn is_regular_file_not_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn is_trusted_root_script_meta(is_symlink: bool, is_file: bool, uid: u32, mode: u32) -> bool {
    !is_symlink && is_file && uid == 0 && (mode & 0o022) == 0
}

fn is_trusted_root_owned_script(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        is_trusted_root_script_meta(m.file_type().is_symlink(), m.is_file(), m.uid(), m.mode())
    })
}

/// Discovers `build-noctalia-deb.sh`.
///
/// Release builds ONLY trust `/usr/share/debian-update/scripts/build-noctalia-deb.sh` verified as
/// a regular non-symlink file owned by root (`uid == 0`) with no group/world write bits. Debug
/// builds retain repository fallbacks for local development and unit tests.
pub fn find_noctalia_builder_script() -> Option<PathBuf> {
    let installed = PathBuf::from(INSTALLED_NOCTALIA_BUILDER);
    if is_trusted_root_owned_script(&installed) {
        return Some(installed);
    }

    #[cfg(debug_assertions)]
    {
        if let Ok(exe) = std::env::current_exe() {
            let mut dir = exe.parent();
            for _ in 0..5 {
                if let Some(d) = dir {
                    let cand = d.join("packaging/2.0/scripts/build-noctalia-deb.sh");
                    if is_regular_file_not_symlink(&cand) {
                        return Some(cand);
                    }
                    dir = d.parent();
                } else {
                    break;
                }
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            let cand = cwd.join("packaging/2.0/scripts/build-noctalia-deb.sh");
            if is_regular_file_not_symlink(&cand) {
                return Some(cand);
            }
        }

        let manifest_fallback = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/2.0/scripts/build-noctalia-deb.sh");
        if is_regular_file_not_symlink(&manifest_fallback) {
            return Some(manifest_fallback);
        }
    }

    None
}

fn validate_noctalia_v5_version_arg(version: &str) -> Result<String, String> {
    let trimmed = version.trim().trim_start_matches('v');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if !(2..=3).contains(&parts.len())
        || parts[0] != "5"
        || !parts
            .iter()
            .all(|seg| !seg.is_empty() && seg.len() <= 4 && seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "Unsupported Noctalia v5 version '{version}'; expected 5.MINOR or 5.MINOR.PATCH."
        ));
    }
    Ok(trimmed.to_owned())
}

/// Builds the unprivileged `/usr/bin/bash build-noctalia-deb.sh` command for Noctalia v5.
pub fn build_noctalia_deb_cmd(
    script: &Path,
    version: &str,
    output_dir: &Path,
    source_sha256: Option<&str>,
) -> Result<Cmd, String> {
    build_noctalia_deb_cmd_for_suite(script, version, output_dir, source_sha256, None)
}

/// Builds the unprivileged `/usr/bin/bash build-noctalia-deb.sh` command for Noctalia v5,
/// optionally pinning `--suite <suite>` (`sid`, `testing`, `forky`, `trixie`, `resolute`, or `stonking`).
pub fn build_noctalia_deb_cmd_for_suite(
    script: &Path,
    version: &str,
    output_dir: &Path,
    source_sha256: Option<&str>,
    suite: Option<&str>,
) -> Result<Cmd, String> {
    let clean_ver = validate_noctalia_v5_version_arg(version)?;
    let script_str = script
        .to_str()
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .ok_or_else(|| "Invalid Noctalia builder script path.".to_owned())?;
    let out_str = output_dir
        .to_str()
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .ok_or_else(|| "Invalid Noctalia build output directory.".to_owned())?;

    let mut args = vec![
        script_str.to_owned(),
        "--version".to_owned(),
        clean_ver,
        "--output-dir".to_owned(),
        out_str.to_owned(),
    ];
    if let Some(raw_suite) = suite {
        let s = raw_suite.trim();
        if !matches!(
            s,
            "sid" | "testing" | "forky" | "trixie" | "resolute" | "stonking"
        ) {
            return Err(format!("Unsupported Noctalia chroot suite {raw_suite:?}."));
        }
        args.push("--suite".to_owned());
        args.push(s.to_owned());
    }
    if let Some(sha) = source_sha256 {
        let hex = sha.trim().to_ascii_lowercase();
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("Noctalia source SHA-256 must be 64 hexadecimal characters.".to_owned());
        }
        args.push("--sha256".to_owned());
        args.push(hex);
    } else {
        args.push("--fetch-release-tag".to_owned());
    }

    Ok(Cmd::parsed(BASH_BIN)
        .args(args)
        .timeout(NOCTALIA_BUILD_TIMEOUT))
}

/// Discovers `build-noble-hyprland-noctalia-opt.sh` using trusted root-owned path in release
/// builds and repository fallbacks in debug builds.
pub fn find_noble_opt_builder_script() -> Option<PathBuf> {
    let installed = PathBuf::from(INSTALLED_NOBLE_OPT_BUILDER);
    if is_trusted_root_owned_script(&installed) {
        return Some(installed);
    }

    #[cfg(debug_assertions)]
    {
        if let Ok(cwd) = std::env::current_dir() {
            let cand = cwd.join("packaging/2.0/scripts/build-noble-hyprland-noctalia-opt.sh");
            if is_regular_file_not_symlink(&cand) {
                return Some(cand);
            }
        }
        let manifest_fallback = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/2.0/scripts/build-noble-hyprland-noctalia-opt.sh");
        if is_regular_file_not_symlink(&manifest_fallback) {
            return Some(manifest_fallback);
        }
    }

    None
}

fn parse_noble_opt_build_output(
    stdout: &str,
    output_dir: &Path,
) -> Result<(PathBuf, String), String> {
    let mut reported_deb: Option<PathBuf> = None;
    let mut reported_sha: Option<String> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("DEBIAN_UPDATE_NOBLE_HYPRLAND_DEB=") {
            if !val.trim().is_empty() {
                reported_deb = Some(PathBuf::from(val.trim()));
            }
        } else if let Some(val) = trimmed.strip_prefix("DEBIAN_UPDATE_NOBLE_HYPRLAND_SHA256=") {
            let hex = val.trim().to_ascii_lowercase();
            if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                reported_sha = Some(hex);
            }
        }
    }

    let deb_path = reported_deb.or_else(|| {
        fs::read_dir(output_dir).ok().and_then(|rd| {
            rd.flatten().map(|e| e.path()).find(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with("norse-hyprland-noctalia_") && n.ends_with(".deb")
                })
            })
        })
    });
    let Some(deb_path) = deb_path else {
        return Err("Noble isolated Hyprland + Noctalia .deb was not produced.".to_owned());
    };
    if !deb_path.is_absolute() || !is_regular_file_not_symlink(&deb_path) {
        return Err(format!(
            "Built Noble .deb is missing or invalid: {}",
            deb_path.display()
        ));
    }
    let (actual_sha, _) =
        debian_update_core::debbuild::sha256_file(&deb_path, NOCTALIA_MAX_DEB_BYTES)
            .map_err(|e| format!("Failed to hash built Noble .deb: {e}"))?;
    if let Some(expected) = reported_sha
        && expected != actual_sha
    {
        return Err(format!(
            "Noble .deb SHA-256 mismatch (builder reported {expected}, disk has {actual_sha})."
        ));
    }
    Ok((deb_path, actual_sha))
}

/// Parses the output of `build-noctalia-deb.sh` and independently verifies the built `.deb` file
/// and its 64-character lowercase SHA-256 digest on disk.
pub fn parse_noctalia_build_output(
    stdout: &str,
    output_dir: &Path,
    version: &str,
) -> Result<BuiltNoctaliaDeb, String> {
    let clean_ver = validate_noctalia_v5_version_arg(version)?;
    let mut reported_deb: Option<PathBuf> = None;
    let mut reported_sha: Option<String> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("DEBIAN_UPDATE_NOCTALIA_DEB=") {
            if !val.trim().is_empty() {
                reported_deb = Some(PathBuf::from(val.trim()));
            }
        } else if let Some(val) = trimmed.strip_prefix("DEBIAN_UPDATE_NOCTALIA_SHA256=") {
            let hex = val.trim().to_ascii_lowercase();
            if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                reported_sha = Some(hex);
            }
        }
    }

    let deb_path = reported_deb
        .unwrap_or_else(|| output_dir.join(format!("noctalia_{clean_ver}-1~norse1_amd64.deb")));
    if !deb_path.is_absolute() {
        return Err(format!(
            "Noctalia builder returned a non-absolute .deb path: {}",
            deb_path.display()
        ));
    }
    if !is_regular_file_not_symlink(&deb_path) {
        return Err(format!(
            "Built Noctalia .deb not found or not a regular file: {}",
            deb_path.display()
        ));
    }

    let (actual_sha, _) =
        debian_update_core::debbuild::sha256_file(&deb_path, NOCTALIA_MAX_DEB_BYTES)
            .map_err(|e| format!("Failed to hash built Noctalia .deb: {e}"))?;
    if let Some(expected) = reported_sha
        && expected != actual_sha
    {
        return Err(format!(
            "Noctalia .deb SHA-256 mismatch (builder reported {expected}, disk has {actual_sha})."
        ));
    }

    Ok(BuiltNoctaliaDeb {
        deb_path,
        sha256: actual_sha,
        version: clean_ver,
    })
}

const PKG_NOCTALIA_INRELEASE_MAX_BYTES: u64 = 512 * 1024;
const PKG_NOCTALIA_PACKAGES_MAX_BYTES: u64 = 4 * 1024 * 1024;
const PKG_NOCTALIA_META_TIMEOUT: Duration = Duration::from_secs(20);
const PKG_NOCTALIA_DEB_TIMEOUT: Duration = Duration::from_secs(120);

/// Parses a Ninja build progress prefix `[done/total]` (e.g. `[42/185] Compiling ...`) at the
/// start of a trimmed output line.
pub fn parse_ninja_compile_progress(line: &str) -> Option<(usize, usize)> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix('[')?;
    let end = rest.find(']')?;
    let inner = &rest[..end];
    let (done_str, total_str) = inner.split_once('/')?;
    let done_s = done_str.trim();
    let total_s = total_str.trim();
    if done_s.is_empty() || total_s.is_empty() {
        return None;
    }
    let done: usize = done_s.parse().ok()?;
    let total: usize = total_s.parse().ok()?;
    if total == 0 || done > total {
        return None;
    }
    Some((done, total))
}

fn validate_pkg_noctalia_suite(suite: &str) -> Result<&str, String> {
    let trimmed = suite.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!("Invalid pkg.noctalia.dev suite {suite:?}."));
    }
    Ok(trimmed)
}

fn validate_pkg_noctalia_deb_filename(filename: &str) -> Result<&str, String> {
    let trimmed = filename.trim().trim_start_matches("./");
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        || !trimmed.ends_with(".deb")
    {
        return Err(format!(
            "Unsafe pkg.noctalia.dev package Filename {filename:?}."
        ));
    }
    Ok(trimmed)
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    let s = raw.trim();
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F'))
}

fn query_deb_control_field(
    runner: &dyn CommandRunner,
    deb_path: &Path,
    field: &str,
) -> Option<String> {
    let deb_str = deb_path.to_str()?;
    let cmd = Cmd::parsed(DPKG_DEB_BIN)
        .args(["-f", "--", deb_str, field])
        .timeout(DPKG_QUERY_TIMEOUT);
    let out = runner.run(&cmd).ok()?;
    if !out.success() || out.timed_out {
        return None;
    }
    let val = out.stdout_text();
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn sanitize_single_line_control_value(raw: &str) -> Result<String, String> {
    let cleaned = raw
        .replace(['\r', '\n'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if cleaned.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("Control metadata contains disallowed control characters.".to_owned());
    }
    Ok(cleaned)
}

/// Fast path: downloads, SHA-256 verifies, unpacks, and merges the official `pkg.noctalia.dev/deb`
/// binary bundle (`noctalia`, `noctalia-data`, `fonts-noctalia-tabler`) into a single local
/// `noctalia_<ver>-1~norse1_amd64.deb` in ~2–3 seconds. Returns `Err` on any error or when
/// `pkg.noctalia.dev` has not yet published `requested_version`, allowing transparent fallback to
/// the sandboxed `mmdebstrap` builder.
fn try_stage_noctalia_binary_deb_from_pkg_repo(
    runner: &dyn CommandRunner,
    suite: &str,
    requested_version: &str,
    staging_dir: &Path,
    tx: Option<&Sender<ActionEvent>>,
    modal_title: &str,
    on_progress: &mut dyn FnMut(String),
) -> Result<BuiltNoctaliaDeb, String> {
    let clean_suite = validate_pkg_noctalia_suite(suite)?;
    let clean_ver = validate_noctalia_v5_version_arg(requested_version)?;

    let emit_modal = |pct: u8, ceil: u8, step: &str| {
        if let Some(sender) = tx {
            let _ = sender.send(ActionEvent::ModalProgress {
                title: modal_title.to_owned(),
                step: step.to_owned(),
                percent: pct,
                soft_ceiling: ceil,
            });
        }
    };

    let work_dir = staging_dir.join("pkg-noctalia-repo");
    let _ = fs::remove_dir_all(&work_dir);
    ensure_private_dir_no_symlink(&work_dir, true)?;

    let res = (|| -> Result<BuiltNoctaliaDeb, String> {
        let msg = format!(
            "Checking pkg.noctalia.dev ({clean_suite}) for Noctalia v{clean_ver} binary package..."
        );
        on_progress(msg.clone());
        emit_modal(12, 22, &msg);

        let inrelease_url = format!(
            "{}/{}/InRelease",
            noctalia_sync::PKG_NOCTALIA_BASE_URL,
            clean_suite
        );
        let inrelease_path = work_dir.join("InRelease");
        let inrelease_cmd = cachyos_mirror::curl_fetch_to_file_cmd(
            &inrelease_url,
            &inrelease_path,
            PKG_NOCTALIA_INRELEASE_MAX_BYTES,
            PKG_NOCTALIA_META_TIMEOUT,
        )?;
        let inrelease_out = runner
            .run(&inrelease_cmd)
            .map_err(|e| format!("Could not fetch pkg.noctalia.dev InRelease: {e}"))?;
        if inrelease_out.timed_out || !inrelease_out.success() {
            return Err(format!(
                "Could not download InRelease from pkg.noctalia.dev ({}): {}",
                clean_suite,
                inrelease_out.stderr_text().trim()
            ));
        }
        let inrelease_bytes = fs::read(&inrelease_path)
            .map_err(|e| format!("Could not read downloaded InRelease: {e}"))?;
        if inrelease_bytes.len() as u64 > PKG_NOCTALIA_INRELEASE_MAX_BYTES {
            return Err("Downloaded InRelease exceeds maximum allowed size.".to_owned());
        }
        let inrelease_text = String::from_utf8(inrelease_bytes)
            .map_err(|_| "Downloaded InRelease is not valid UTF-8.".to_owned())?;
        let expected_packages_sha = noctalia_sync::parse_inrelease_packages_sha256(&inrelease_text)
            .ok_or_else(|| {
                format!("No Packages SHA-256 entry found in pkg.noctalia.dev/{clean_suite} InRelease.")
            })?;

        let packages_url = format!(
            "{}/{}/Packages",
            noctalia_sync::PKG_NOCTALIA_BASE_URL,
            clean_suite
        );
        let packages_path = work_dir.join("Packages");
        let packages_cmd = cachyos_mirror::curl_fetch_to_file_cmd(
            &packages_url,
            &packages_path,
            PKG_NOCTALIA_PACKAGES_MAX_BYTES,
            PKG_NOCTALIA_META_TIMEOUT,
        )?;
        let packages_out = runner
            .run(&packages_cmd)
            .map_err(|e| format!("Could not fetch pkg.noctalia.dev Packages: {e}"))?;
        if packages_out.timed_out || !packages_out.success() {
            return Err(format!(
                "Could not download Packages from pkg.noctalia.dev ({}): {}",
                clean_suite,
                packages_out.stderr_text().trim()
            ));
        }
        let packages_bytes = fs::read(&packages_path)
            .map_err(|e| format!("Could not read downloaded Packages: {e}"))?;
        if packages_bytes.len() as u64 > PKG_NOCTALIA_PACKAGES_MAX_BYTES {
            return Err("Downloaded Packages index exceeds maximum allowed size.".to_owned());
        }
        let actual_packages_sha = debbuild::sha256_bytes(&packages_bytes);
        if !actual_packages_sha.eq_ignore_ascii_case(&expected_packages_sha) {
            return Err(format!(
                "Packages SHA-256 mismatch against InRelease (expected {expected_packages_sha}, got {actual_packages_sha})."
            ));
        }
        let packages_text = String::from_utf8(packages_bytes)
            .map_err(|_| "Downloaded Packages index is not valid UTF-8.".to_owned())?;

        let entries =
            noctalia_sync::parse_noctalia_packages_bundle(&packages_text, "amd64", &clean_ver)
                .ok_or_else(|| {
                    format!(
                        "Noctalia v{clean_ver} amd64 binary bundle is not yet available in pkg.noctalia.dev/{clean_suite}."
                    )
                })?;
        if entries.is_empty() {
            return Err("Parsed pkg.noctalia.dev bundle is empty.".to_owned());
        }
        let main_entry = entries
            .iter()
            .find(|e| e.package == "noctalia")
            .ok_or_else(|| "pkg.noctalia.dev bundle missing 'noctalia' package.".to_owned())?;
        for req_pkg in ["noctalia", "noctalia-data", "fonts-noctalia-tabler"] {
            if !entries.iter().any(|e| e.package == req_pkg) {
                return Err(format!(
                    "pkg.noctalia.dev bundle missing required package '{req_pkg}'."
                ));
            }
        }

        let raw_ver = main_entry.version.trim();
        let upstream_ver = raw_ver.split(['-', '~']).next().unwrap_or(&clean_ver);
        let validated_upstream_ver = validate_noctalia_v5_version_arg(upstream_ver)?;

        let unpack_root = work_dir.join("root");
        ensure_private_dir_no_symlink(&unpack_root, true)?;

        let dl_msg = format!(
            "Downloading verified Noctalia v{validated_upstream_ver} binary bundle ({clean_suite})..."
        );
        on_progress(dl_msg.clone());
        emit_modal(24, 66, &dl_msg);

        let dl_start = Instant::now();
        let mut downloaded_bytes = 0u64;
        let mut downloaded_debs: Vec<(String, PathBuf)> = Vec::with_capacity(entries.len());

        for (idx, entry) in entries.iter().enumerate() {
            let rel_filename = validate_pkg_noctalia_deb_filename(&entry.filename)?;
            if !is_valid_sha256_hex(&entry.sha256) {
                return Err(format!(
                    "Invalid SHA-256 metadata for {} in Packages.",
                    entry.package
                ));
            }
            if entry.size == 0 || entry.size > NOCTALIA_MAX_DEB_BYTES {
                return Err(format!(
                    "Invalid size ({}) for {} in Packages.",
                    entry.size, entry.package
                ));
            }

            let pkg_safe: String = entry
                .package
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            if pkg_safe.is_empty() {
                return Err(format!("Invalid package name {:?}.", entry.package));
            }

            let deb_url = format!(
                "{}/{}/{}",
                noctalia_sync::PKG_NOCTALIA_BASE_URL,
                clean_suite,
                rel_filename
            );
            let local_deb = work_dir.join(format!("{pkg_safe}-{idx}.deb"));
            let dl_cmd = cachyos_mirror::curl_fetch_to_file_cmd(
                &deb_url,
                &local_deb,
                NOCTALIA_MAX_DEB_BYTES,
                PKG_NOCTALIA_DEB_TIMEOUT,
            )?;
            let dl_out = runner
                .run(&dl_cmd)
                .map_err(|e| format!("Could not download {}: {e}", entry.package))?;
            if dl_out.timed_out || !dl_out.success() {
                return Err(format!(
                    "Failed to download {} from pkg.noctalia.dev: {}",
                    entry.package,
                    dl_out.stderr_text().trim()
                ));
            }

            let (actual_sha, actual_size) = debbuild::sha256_file(&local_deb, NOCTALIA_MAX_DEB_BYTES)
                .map_err(|e| format!("Failed to verify {} SHA-256: {e}", entry.package))?;
            if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
                return Err(format!(
                    "SHA-256 mismatch for {} (expected {}, got {actual_sha}).",
                    entry.package, entry.sha256
                ));
            }
            if actual_size != entry.size {
                return Err(format!(
                    "Size mismatch for {} (expected {}, got {actual_size}).",
                    entry.package, entry.size
                ));
            }

            downloaded_bytes = downloaded_bytes.saturating_add(actual_size);
            let is_last = idx + 1 == entries.len();
            if let Some(sender) = tx {
                let elapsed_secs = dl_start.elapsed().as_secs_f64().max(0.05);
                let bps = ((downloaded_bytes as f64) / elapsed_secs) as u64;
                let _ = sender.send(ActionEvent::HelperProgress(Event::DownloadSpeed {
                    bytes_per_sec: bps.max(1),
                    final_rate: is_last,
                }));
            }
            let pct = 24 + (((idx + 1) * 42) / entries.len().max(1)) as u8;
            emit_modal(
                pct,
                (pct + 8).min(72),
                &format!("Verified {} ({}/{}).", entry.package, idx + 1, entries.len()),
            );
            downloaded_debs.push((entry.package.clone(), local_deb));
        }

        emit_modal(
            68,
            84,
            &format!("Merging & repackaging Noctalia v{validated_upstream_ver} .deb..."),
        );

        let root_str = unpack_root
            .to_str()
            .ok_or_else(|| "Non-UTF-8 unpack root path.".to_owned())?;
        let mut main_deb_path: Option<PathBuf> = None;
        for (pkg_name, deb_file) in &downloaded_debs {
            if pkg_name == "noctalia" {
                main_deb_path = Some(deb_file.clone());
            }
            let deb_str = deb_file
                .to_str()
                .ok_or_else(|| "Non-UTF-8 downloaded .deb path.".to_owned())?;
            let extract_cmd = Cmd::parsed(DPKG_DEB_BIN)
                .args(["-x", "--", deb_str, root_str])
                .timeout(Duration::from_secs(60));
            let ex_out = runner
                .run(&extract_cmd)
                .map_err(|e| format!("Could not unpack {pkg_name}: {e}"))?;
            if ex_out.timed_out || !ex_out.success() {
                return Err(format!(
                    "dpkg-deb -x failed for {pkg_name}: {}",
                    ex_out.stderr_text().trim()
                ));
            }
        }

        let main_deb =
            main_deb_path.ok_or_else(|| "Missing main 'noctalia' .deb path.".to_owned())?;
        let raw_depends = main_entry
            .depends
            .clone()
            .or_else(|| query_deb_control_field(runner, &main_deb, "Depends"))
            .unwrap_or_default();
        let rewritten_depends =
            sanitize_single_line_control_value(&noctalia_sync::rewrite_merged_noctalia_depends(&raw_depends))?;
        let raw_recommends = main_entry
            .recommends
            .clone()
            .or_else(|| query_deb_control_field(runner, &main_deb, "Recommends"));
        let recommends = match raw_recommends {
            Some(r) => {
                let s = sanitize_single_line_control_value(&r)?;
                (!s.is_empty()).then_some(s)
            }
            None => None,
        };

        let debian_dir = unpack_root.join("DEBIAN");
        ensure_private_dir_no_symlink(&debian_dir, false)?;
        fs::set_permissions(&debian_dir, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("Cannot chmod DEBIAN dir: {e}"))?;

        let mut control = format!(
            "Package: noctalia\n\
             Version: {validated_upstream_ver}-1~norse1\n\
             Section: x11\n\
             Priority: optional\n\
             Architecture: amd64\n\
             Maintainer: debian-update local builder <root@localhost>\n\
             Provides: notification-daemon\n"
        );
        if !rewritten_depends.is_empty() {
            control.push_str(&format!("Depends: {rewritten_depends}\n"));
        }
        if let Some(rec) = recommends {
            control.push_str(&format!("Recommends: {rec}\n"));
        }
        control.push_str(
            "Homepage: https://github.com/noctalia-dev/noctalia\n\
             Description: Wayland desktop shell for Hyprland (Noctalia v5)\n \
              Native C++23 and Luau desktop shell for Hyprland and Wayland compositors,\n \
              repackaged from verified pkg.noctalia.dev binary packages.\n",
        );

        let control_path = debian_dir.join("control");
        fs::write(&control_path, control.as_bytes())
            .map_err(|e| format!("Cannot write DEBIAN/control: {e}"))?;
        fs::set_permissions(&control_path, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("Cannot chmod DEBIAN/control: {e}"))?;

        let out_deb = staging_dir.join(format!("noctalia_{validated_upstream_ver}-1~norse1_amd64.deb"));
        let out_str = out_deb
            .to_str()
            .ok_or_else(|| "Non-UTF-8 output .deb path.".to_owned())?;
        let build_cmd = Cmd::parsed(DPKG_DEB_BIN)
            .args(["--root-owner-group", "--build", "--", root_str, out_str])
            .timeout(Duration::from_secs(120));
        let build_out = runner
            .run(&build_cmd)
            .map_err(|e| format!("Could not build merged noctalia .deb: {e}"))?;
        if build_out.timed_out || !build_out.success() {
            return Err(format!(
                "dpkg-deb --build failed: {}",
                build_out.stderr_text().trim()
            ));
        }

        ensure_local_deb_mode_0644(&out_deb)?;
        let (sha256, _) = debbuild::sha256_file(&out_deb, NOCTALIA_MAX_DEB_BYTES)
            .map_err(|e| format!("Failed to hash merged noctalia .deb: {e}"))?;

        Ok(BuiltNoctaliaDeb {
            deb_path: out_deb,
            sha256,
            version: validated_upstream_ver,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    res
}

fn spawn_line_reader<R: Read + Send + 'static>(
    mut pipe: R,
    is_stderr: bool,
    tx: Sender<(bool, String, Vec<u8>)>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut line_acc: Vec<u8> = Vec::new();
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    for &b in &buf[..n] {
                        if b == b'\n' || b == b'\r' {
                            let line = String::from_utf8_lossy(&line_acc).into_owned();
                            let mut raw = std::mem::take(&mut line_acc);
                            raw.push(b);
                            let _ = tx.send((is_stderr, line, raw));
                        } else {
                            line_acc.push(b);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if !line_acc.is_empty() {
            let line = String::from_utf8_lossy(&line_acc).into_owned();
            let _ = tx.send((is_stderr, line, line_acc));
        }
    })
}

fn run_noctalia_builder_deb(
    runner: &dyn CommandRunner,
    build_cmd: &Cmd,
    stream_live: bool,
    mut on_line: impl FnMut(&str),
) -> std::io::Result<debian_update_core::runner::Output> {
    if !stream_live {
        let out = runner.run(build_cmd)?;
        for line in out.stdout_text().lines() {
            on_line(line);
        }
        for line in out.stderr_text().lines() {
            on_line(line);
        }
        return Ok(out);
    }

    let mut command = Command::new(&build_cmd.program);
    command.args(&build_cmd.args);
    for (k, v) in &build_cmd.env {
        command.env(k, v);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command.spawn()?;
    let (line_tx, line_rx) = mpsc::channel::<(bool, String, Vec<u8>)>();
    let out_handle = child
        .stdout
        .take()
        .map(|p| spawn_line_reader(p, false, line_tx.clone()));
    let err_handle = child
        .stderr
        .take()
        .map(|p| spawn_line_reader(p, true, line_tx.clone()));
    drop(line_tx);

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let started = Instant::now();
    let mut timed_out = false;

    loop {
        if let Some(limit) = build_cmd.timeout
            && !timed_out
            && started.elapsed() >= limit
        {
            timed_out = true;
            let _ = child.kill();
        }
        match line_rx.recv_timeout(Duration::from_millis(100)) {
            Ok((is_stderr, line, raw)) => {
                if is_stderr {
                    stderr_bytes.extend_from_slice(&raw);
                } else {
                    stdout_bytes.extend_from_slice(&raw);
                }
                if !line.trim().is_empty() {
                    on_line(&line);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }
    let status = child.wait()?;
    Ok(debian_update_core::runner::Output {
        code: status.code(),
        stdout: stdout_bytes,
        stderr: stderr_bytes,
        timed_out,
    })
}

fn classify_noctalia_builder_line(line: &str, version: &str) -> Option<(u8, u8, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((done, total)) = parse_ninja_compile_progress(trimmed) {
        let pct = (50usize + (done * 35) / total).min(85) as u8;
        let ceil = (pct + 4).min(86);
        return Some((
            pct,
            ceil,
            format!("Compiling Noctalia v{version} ({done}/{total})..."),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("I: ") {
        let short = if rest.starts_with("downloading") {
            "Chroot: downloading Debian build packages...".to_owned()
        } else if rest.starts_with("extracting") {
            "Chroot: extracting base build environment...".to_owned()
        } else if rest.starts_with("installing") {
            "Chroot: installing C++23 / Wayland build dependencies...".to_owned()
        } else if rest.starts_with("running --customize-hook") {
            "Chroot: preparing Noctalia build tree...".to_owned()
        } else {
            format!("Chroot: {rest}")
        };
        return Some((32, 49, short));
    }
    if trimmed.contains("The Meson build system") || trimmed.contains("meson setup") {
        return Some((48, 52, format!("Configuring Meson build for Noctalia v{version}...")));
    }
    if trimmed.contains("Installing files") || trimmed.contains("dpkg-shlibdeps") {
        return Some((
            86,
            91,
            "Staging Noctalia & resolving Debian shlibdeps...".to_owned(),
        ));
    }
    if trimmed.starts_with("dpkg-deb: building package") {
        return Some((92, 95, format!("Packaging verified Noctalia v{version} .deb...")));
    }
    None
}

/// Runs the complete 1-flow Hyprland + Noctalia v5 installation sequence for the detected host
/// distribution via [`install_hyprland_and_noctalia_for_distro_sync`].
#[allow(clippy::too_many_arguments)]
pub fn install_hyprland_and_noctalia_sync(
    runner: &dyn CommandRunner,
    hyprland_packages: &[String],
    noctalia_version: &str,
    need_noctalia_build: bool,
    builder_script: Option<&Path>,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let profile = DistroProfile::detect(&SysRoot::real());
    install_hyprland_and_noctalia_for_distro_with_progress(
        runner,
        &profile,
        hyprland_packages,
        noctalia_version,
        need_noctalia_build,
        builder_script,
        staging_dir,
        respect_gate,
        None,
        false,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn install_hyprland_and_noctalia_with_progress(
    runner: &dyn CommandRunner,
    hyprland_packages: &[String],
    noctalia_version: &str,
    need_noctalia_build: bool,
    builder_script: Option<&Path>,
    staging_dir: &Path,
    respect_gate: bool,
    tx: Option<&Sender<ActionEvent>>,
    stream_live: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let profile = DistroProfile::detect(&SysRoot::real());
    install_hyprland_and_noctalia_for_distro_with_progress(
        runner,
        &profile,
        hyprland_packages,
        noctalia_version,
        need_noctalia_build,
        builder_script,
        staging_dir,
        respect_gate,
        tx,
        stream_live,
        on_progress,
    )
}

fn check_trixie_backports_hyprland_candidate(runner: &dyn CommandRunner) -> Result<(), String> {
    let cmd = Cmd::parsed(APT_CACHE_BIN)
        .args(["policy", "hyprland"])
        .timeout(Duration::from_secs(10));
    let Ok(out) = runner.run(&cmd) else {
        return Ok(());
    };
    if !out.success() || out.timed_out {
        return Ok(());
    }
    let text = out.stdout_text();
    let Some(candidate) = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Candidate:"))
        .map(str::trim)
    else {
        return Ok(());
    };
    if candidate == "(none)" {
        return Err(
            "Debian 13 (Trixie) requires trixie-backports for Hyprland >= 0.55. Enable trixie-backports in Software Sources and refresh APT (apt-get install -t trixie-backports hyprland)."
                .to_owned(),
        );
    }
    if debver::compare(candidate, "0.55.0") == Some(std::cmp::Ordering::Less) {
        return Err(format!(
            "APT candidate for hyprland is {candidate} (< 0.55.0). Target trixie-backports explicitly (`sudo apt-get install -t trixie-backports hyprland xdg-desktop-portal-hyprland hyprlock hypridle hyprpaper hyprpolkitagent`)."
        ));
    }
    Ok(())
}

fn command_on_path(bin: &str) -> bool {
    let search_dirs = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default();
    for dir in search_dirs.into_iter().chain(
        ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .into_iter()
            .map(PathBuf::from),
    ) {
        if dir.join(bin).is_file() {
            return true;
        }
    }
    false
}

fn missing_noctalia_build_packages(has_cmd: impl Fn(&str) -> bool) -> Vec<&'static str> {
    [
        ("mmdebstrap", "mmdebstrap"),
        ("newuidmap", "uidmap"),
        ("curl", "curl"),
    ]
    .into_iter()
    .filter_map(|(bin, pkg)| (!has_cmd(bin)).then_some(pkg))
    .collect()
}

/// Distro-aware 1-flow Hyprland + Noctalia v5 installation sequence:
/// 1. Evaluates `plan_hyprland_noctalia_recipe` (blocking unsupported/COSMIC/Bookworm/Jammy bases).
/// 2. On Ubuntu 24.04 (`IsolatedOptBundle`), installs `HYPRLAND_NOBLE_HOST_PLUMBING_PACKAGES`
///    and invokes `build-noble-hyprland-noctalia-opt.sh` if available (or returns clear guidance).
/// 3. On Debian 13 (`trixie-backports`), verifies `trixie-backports` Hyprland >= 0.55 availability.
/// 4. Builds Noctalia v5 inside a host-matched `mmdebstrap` chroot (`mmdebstrap_suite_for_distro`)
///    and installs via `HelperRequest::InstallLocalDeb`.
#[allow(clippy::too_many_arguments)]
pub fn install_hyprland_and_noctalia_for_distro_sync(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    hyprland_packages: &[String],
    noctalia_version: &str,
    need_noctalia_build: bool,
    builder_script: Option<&Path>,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    install_hyprland_and_noctalia_for_distro_with_progress(
        runner,
        profile,
        hyprland_packages,
        noctalia_version,
        need_noctalia_build,
        builder_script,
        staging_dir,
        respect_gate,
        None,
        false,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn install_hyprland_and_noctalia_for_distro_with_progress(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    hyprland_packages: &[String],
    noctalia_version: &str,
    need_noctalia_build: bool,
    builder_script: Option<&Path>,
    staging_dir: &Path,
    respect_gate: bool,
    tx: Option<&Sender<ActionEvent>>,
    stream_live: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let modal_title = format!("Installing Noctalia v{noctalia_version}");
    let emit_modal = |pct: u8, ceil: u8, step: &str| {
        if let Some(sender) = tx {
            let _ = sender.send(ActionEvent::ModalProgress {
                title: modal_title.clone(),
                step: step.to_owned(),
                percent: pct,
                soft_ceiling: ceil,
            });
        }
    };
    let clean_ver = match validate_noctalia_v5_version_arg(noctalia_version) {
        Ok(v) => v,
        Err(err) => {
            return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
        }
    };

    let recipe = curated::plan_hyprland_noctalia_recipe(profile, &BTreeSet::new());
    if recipe.tier == HyprlandRecipeTier::Blocked
        && (profile.track.is_franken_mixed()
            || profile.base != DebianBase::Unknown
            || profile.kind != DistroKind::UnknownDebianLike)
    {
        let reason = match &recipe.verdict {
            debian_update_core::shield::ShieldVerdict::HardBlock { reason, .. } => reason.clone(),
            _ => format!(
                "Hyprland + Noctalia v5 is blocked on {} ({}).",
                profile.kind.display_name(),
                profile.base.slug()
            ),
        };
        return failed_helper_outcome(HelperVerb::Install, reason, Vec::new());
    }

    let effective_need_noctalia_build = if need_noctalia_build {
        true
    } else {
        match debian_update_core::dpkg::installed(runner) {
            Ok(pkgs) => !pkgs
                .iter()
                .any(|p| p.name == "noctalia" && p.is_installed()),
            Err(_) => false,
        }
    };

    if recipe.tier == HyprlandRecipeTier::IsolatedOptBundle {
        if hyprland_packages.is_empty() && !effective_need_noctalia_build {
            return HelperRunOutcome {
                verb: HelperVerb::Install,
                exit: HelperExitKind::Succeeded,
                events: Vec::new(),
                stderr: String::new(),
            };
        }
        if respect_gate {
            let root = live_gate_root();
            for verb in [HelperVerb::Install, HelperVerb::InstallLocalDeb] {
                if !is_helper_verb_open(verb, &root) {
                    let msg = format!(
                        "Ubuntu 24.04 isolated Hyprland + Noctalia v{clean_ver} bundle is ready, but privileged execution is currently in read-only mode ({}).",
                        gate_closed_message(verb)
                    );
                    return HelperRunOutcome {
                        verb,
                        exit: HelperExitKind::GateClosed(msg.clone()),
                        events: Vec::new(),
                        stderr: msg,
                    };
                }
            }
        }

        let mut all_events = Vec::new();
        let plumbing: Vec<String> = HYPRLAND_NOBLE_HOST_PLUMBING_PACKAGES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        on_progress(format!(
            "Installing {} Ubuntu 24.04 (Noble) universe plumbing package(s) via APT...",
            plumbing.len()
        ));
        let apt_req = HelperRequest::Install {
            packages: plumbing,
            allow_mixed_archives: false,
        };
        let apt_outcome = run_helper_sync(runner, &apt_req, respect_gate);
        all_events.extend(apt_outcome.events.iter().cloned());
        if apt_outcome.exit != HelperExitKind::Succeeded {
            return apt_outcome;
        }

        if effective_need_noctalia_build {
            let noble_script = find_noble_opt_builder_script().or_else(|| {
                builder_script
                    .and_then(|p| p.parent())
                    .map(|d| d.join("build-noble-hyprland-noctalia-opt.sh"))
                    .filter(|p| {
                        if cfg!(debug_assertions) {
                            is_regular_file_not_symlink(p)
                        } else {
                            is_trusted_root_owned_script(p)
                        }
                    })
            });
            let Some(script_path) = noble_script else {
                let msg = format!(
                    "Ubuntu 24.04 (Noble) requires the isolated /opt/norse-apps/hyprland-noctalia/ bundle builder ({INSTALLED_NOBLE_OPT_BUILDER} + rootless Podman) because pkg.noctalia.dev has no noble suite and noble lacks WirePlumber 0.5 / sdbus-c++ 2. Install podman and the Noble opt-bundle script, or upgrade to Ubuntu 26.04 LTS (Resolute)."
                );
                return failed_helper_outcome(HelperVerb::InstallLocalDeb, msg, all_events);
            };

            let Some(script_str) = script_path
                .to_str()
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
            else {
                return failed_helper_outcome(
                    HelperVerb::InstallLocalDeb,
                    "Invalid Noble opt-bundle builder script path.".to_owned(),
                    all_events,
                );
            };
            let Some(out_str) = staging_dir
                .to_str()
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
            else {
                return failed_helper_outcome(
                    HelperVerb::InstallLocalDeb,
                    "Invalid staging directory for Noble opt-bundle.".to_owned(),
                    all_events,
                );
            };
            on_progress(format!(
                "Building isolated /opt/norse-apps/hyprland-noctalia (Noctalia v{clean_ver}) for Ubuntu 24.04 via Podman..."
            ));
            let build_cmd = Cmd::parsed(BASH_BIN)
                .args([
                    script_str,
                    "--noctalia-version",
                    &clean_ver,
                    "--output-dir",
                    out_str,
                ])
                .timeout(NOCTALIA_BUILD_TIMEOUT);
            let build_out = match runner.run(&build_cmd) {
                Ok(o) => o,
                Err(err) => {
                    return failed_helper_outcome(
                        HelperVerb::InstallLocalDeb,
                        format!("Could not start Noble opt-bundle builder: {err}"),
                        all_events,
                    );
                }
            };
            if build_out.timed_out || !build_out.success() {
                let detail = build_out.stderr_text();
                let msg = if detail.trim().is_empty() {
                    format!(
                        "Noble opt-bundle build failed (exit {:?}, timed_out={}).",
                        build_out.code, build_out.timed_out
                    )
                } else {
                    format!("Noble opt-bundle build failed: {}", detail.trim())
                };
                return failed_helper_outcome(HelperVerb::InstallLocalDeb, msg, all_events);
            }
            let (deb_path, sha256) =
                match parse_noble_opt_build_output(&build_out.stdout_text(), staging_dir) {
                    Ok(pair) => pair,
                    Err(err) => {
                        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, all_events);
                    }
                };
            on_progress(format!(
                "Installing verified isolated bundle {}...",
                deb_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("norse-hyprland-noctalia.deb")
            ));
            let deb_req = HelperRequest::InstallLocalDeb {
                deb_path,
                sha256,
                allow_mixed_archives: false,
            };
            let mut deb_outcome = run_helper_sync(runner, &deb_req, respect_gate);
            all_events.extend(deb_outcome.events);
            deb_outcome.events = all_events;
            return deb_outcome;
        }

        return HelperRunOutcome {
            verb: HelperVerb::Install,
            exit: HelperExitKind::Succeeded,
            events: all_events,
            stderr: String::new(),
        };
    }

    // Stage 1 package set: missing Hyprland session packages (filtering omitted packages such as
    // Debian-only `desktop-base` on Ubuntu/Mint or `uwsm` on non-systemd hosts). Build
    // prerequisites (`mmdebstrap`, `uidmap`, `curl`) are only needed if the fast
    // `pkg.noctalia.dev/deb` path is unavailable and we fall back to `mmdebstrap`.
    let filtered_hyprland: Vec<String> = hyprland_packages
        .iter()
        .filter(|pkg| !recipe.omitted_packages.contains(&pkg.as_str()))
        .cloned()
        .collect();
    let pkg_repo_suite = if effective_need_noctalia_build {
        noctalia_sync::pkg_noctalia_suite_for_base(profile.base)
    } else {
        None
    };

    if filtered_hyprland.is_empty() && !effective_need_noctalia_build {
        return HelperRunOutcome {
            verb: HelperVerb::Install,
            exit: HelperExitKind::Succeeded,
            events: Vec::new(),
            stderr: String::new(),
        };
    }

    if respect_gate {
        let root = live_gate_root();
        let required_verb = if !filtered_hyprland.is_empty() {
            HelperVerb::Install
        } else {
            HelperVerb::InstallLocalDeb
        };
        if !is_helper_verb_open(required_verb, &root) {
            let msg = format!(
                "Hyprland + Noctalia v{clean_ver} 1-flow installation is ready, but privileged execution is currently in read-only mode ({}).",
                gate_closed_message(required_verb)
            );
            return HelperRunOutcome {
                verb: required_verb,
                exit: HelperExitKind::GateClosed(msg.clone()),
                events: Vec::new(),
                stderr: msg,
            };
        }
    }

    let mut all_events = Vec::new();

    // Stage 1: Install missing Hyprland session packages via APT. If pkg.noctalia.dev is not
    // applicable, also include any missing mmdebstrap build prerequisites in the same APT call.
    let mut stage1_packages = filtered_hyprland;
    let mut prereqs_checked_in_stage1 = false;
    if effective_need_noctalia_build && pkg_repo_suite.is_none() {
        prereqs_checked_in_stage1 = true;
        for pkg in missing_noctalia_build_packages(command_on_path) {
            if !recipe.omitted_packages.contains(&pkg)
                && !stage1_packages.iter().any(|existing| existing == pkg)
            {
                stage1_packages.push(pkg.to_owned());
            }
        }
    }

    if !stage1_packages.is_empty() {
        if recipe.apt_target_release == Some("trixie-backports")
            && let Err(err) = check_trixie_backports_hyprland_candidate(runner)
        {
            return failed_helper_outcome(HelperVerb::Install, err, all_events);
        }
        let msg = format!(
            "Installing {} {} Hyprland session package(s) via APT{}...",
            stage1_packages.len(),
            profile.kind.display_name(),
            recipe
                .apt_target_release
                .map(|t| format!(" ({t})"))
                .unwrap_or_default()
        );
        on_progress(msg.clone());
        emit_modal(8, 20, &msg);
        let apt_req = HelperRequest::Install {
            packages: stage1_packages,
            allow_mixed_archives: false,
        };
        let apt_outcome = run_helper_sync(runner, &apt_req, respect_gate);
        all_events.extend(apt_outcome.events.iter().cloned());
        if apt_outcome.exit != HelperExitKind::Succeeded {
            return apt_outcome;
        }
    }

    // Stage 2 & 3: Fast pkg.noctalia.dev binary .deb merge (~2-3s), or sandboxed mmdebstrap fallback.
    if effective_need_noctalia_build {
        let mut built_opt: Option<BuiltNoctaliaDeb> = None;

        if let Some(suite) = pkg_repo_suite {
            match try_stage_noctalia_binary_deb_from_pkg_repo(
                runner,
                suite,
                &clean_ver,
                staging_dir,
                tx,
                &modal_title,
                on_progress,
            ) {
                Ok(built) => {
                    built_opt = Some(built);
                }
                Err(err) => {
                    let fallback_msg = format!(
                        "pkg.noctalia.dev ({suite}) binary package unavailable ({err}); falling back to sandboxed mmdebstrap build..."
                    );
                    on_progress(fallback_msg.clone());
                    emit_modal(20, 26, &fallback_msg);
                }
            }
        }

        let built = if let Some(fast_built) = built_opt {
            fast_built
        } else {
            if !prereqs_checked_in_stage1 {
                let missing_prereqs: Vec<String> = missing_noctalia_build_packages(command_on_path)
                    .into_iter()
                    .filter(|pkg| !recipe.omitted_packages.contains(pkg))
                    .map(str::to_owned)
                    .collect();
                if !missing_prereqs.is_empty() {
                    let prereq_msg = format!(
                        "Installing {} Noctalia chroot build prerequisite(s) via APT...",
                        missing_prereqs.len()
                    );
                    on_progress(prereq_msg.clone());
                    emit_modal(21, 25, &prereq_msg);
                    let apt_req = HelperRequest::Install {
                        packages: missing_prereqs,
                        allow_mixed_archives: false,
                    };
                    let apt_outcome = run_helper_sync(runner, &apt_req, respect_gate);
                    all_events.extend(apt_outcome.events.iter().cloned());
                    if apt_outcome.exit != HelperExitKind::Succeeded {
                        return apt_outcome;
                    }
                }
            }

            let Some(script_path) = builder_script else {
                let msg = format!(
                    "Noctalia builder script not found (expected {INSTALLED_NOCTALIA_BUILDER})."
                );
                return failed_helper_outcome(HelperVerb::InstallLocalDeb, msg, all_events);
            };

            let suite = curated::mmdebstrap_suite_for_distro(profile);
            let build_msg = format!(
                "Building Noctalia v{clean_ver} .deb inside isolated rootless mmdebstrap chroot{}...",
                suite.map(|s| format!(" ({s})")).unwrap_or_default()
            );
            on_progress(build_msg.clone());
            emit_modal(24, 48, &build_msg);
            let build_cmd = match build_noctalia_deb_cmd_for_suite(
                script_path,
                &clean_ver,
                staging_dir,
                None,
                suite,
            ) {
                Ok(c) => c,
                Err(err) => {
                    return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, all_events);
                }
            };

            let mut last_stream_pct = 24u8;
            let mut last_stream_emit = Instant::now() - Duration::from_secs(1);
            let build_out = match run_noctalia_builder_deb(runner, &build_cmd, stream_live, |line| {
                if let Some((pct, ceil, detail)) = classify_noctalia_builder_line(line, &clean_ver) {
                    let now = Instant::now();
                    let is_compile_finish =
                        parse_ninja_compile_progress(line).is_some_and(|(d, t)| d == t);
                    if pct > last_stream_pct
                        || is_compile_finish
                        || now.saturating_duration_since(last_stream_emit)
                            >= Duration::from_millis(350)
                    {
                        last_stream_pct = last_stream_pct.max(pct);
                        last_stream_emit = now;
                        emit_modal(last_stream_pct, ceil, &detail);
                    }
                }
            }) {
                Ok(o) => o,
                Err(err) => {
                    let msg = format!("Could not start Noctalia builder script: {err}");
                    return failed_helper_outcome(HelperVerb::InstallLocalDeb, msg, all_events);
                }
            };
            if build_out.timed_out {
                let msg = format!("Noctalia v{clean_ver} chroot build timed out.");
                return HelperRunOutcome {
                    verb: HelperVerb::InstallLocalDeb,
                    exit: HelperExitKind::Failed {
                        code: build_out.code,
                        message: msg.clone(),
                    },
                    events: all_events,
                    stderr: msg,
                };
            }
            if !build_out.success() {
                let err_txt = build_out.stderr_text();
                let detail = err_txt.trim();
                let msg = if detail.is_empty() {
                    format!(
                        "Noctalia v{clean_ver} build failed with exit code {:?}.",
                        build_out.code
                    )
                } else {
                    format!("Noctalia v{clean_ver} build failed: {detail}")
                };
                return HelperRunOutcome {
                    verb: HelperVerb::InstallLocalDeb,
                    exit: HelperExitKind::Failed {
                        code: build_out.code,
                        message: msg.clone(),
                    },
                    events: all_events,
                    stderr: msg,
                };
            }

            match parse_noctalia_build_output(&build_out.stdout_text(), staging_dir, &clean_ver) {
                Ok(b) => b,
                Err(err) => {
                    return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, all_events);
                }
            }
        };

        let install_msg = format!(
            "Installing verified Noctalia v{} package ({})...",
            built.version,
            built
                .deb_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("noctalia.deb")
        );
        on_progress(install_msg.clone());
        emit_modal(88, 97, &install_msg);
        let deb_req = HelperRequest::InstallLocalDeb {
            deb_path: built.deb_path,
            sha256: built.sha256,
            allow_mixed_archives: false,
        };
        let mut deb_outcome = run_helper_sync(runner, &deb_req, respect_gate);
        all_events.extend(deb_outcome.events);
        deb_outcome.events = all_events;
        return deb_outcome;
    }

    HelperRunOutcome {
        verb: HelperVerb::Install,
        exit: HelperExitKind::Succeeded,
        events: all_events,
        stderr: String::new(),
    }
}

fn utc_backup_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    // Civil date from Unix days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}

/// Deploys canonical Hyprland + Noctalia v5 + Norse Cursor Type 1 user config into `home/.config`
/// with `.bak-*` backups for any existing non-managed files. Never follows symlinks.
pub fn deploy_hyprland_user_config(home: &Path, gpu: &GpuProfile) -> Result<String, String> {
    let config_root = home.join(".config");
    let stamp = utc_backup_stamp();
    let discovered = curated::discover_desktop_entries(Path::new("/usr/share/applications"));

    let profile = DistroProfile::detect(&SysRoot::real());
    let hyprland_ver = dpkg::installed(&SystemRunner).ok().and_then(|pkgs| {
        pkgs.into_iter()
            .find(|p| p.is_installed() && p.name == "hyprland")
            .map(|p| p.version)
    });
    let style = hyprland_ver
        .as_deref()
        .map(noctalia_sync::hypr_config_style_for_version)
        .unwrap_or_else(|| {
            curated::plan_hyprland_noctalia_recipe(&profile, &BTreeSet::new()).config_style
        });

    let files = render_hyprland_user_configs_for_distro(gpu, &discovered, profile.kind, style)?;
    let plan = curated::plan_user_config_deploy(&config_root, &files, &stamp, true, false)?;

    let mut written = 0usize;
    let mut backed_up = 0usize;
    let mut skipped = 0usize;

    for (planned, rendered) in plan.files.iter().zip(files.iter()) {
        let dest_path = config_root.join(&planned.rel_path);
        match &planned.action {
            UserConfigAction::Unchanged => {}
            UserConfigAction::SkipUserOwned { .. } => {
                skipped += 1;
            }
            UserConfigAction::Create | UserConfigAction::UpdateManaged => {
                atomic_write_regular_file(&dest_path, &rendered.content)?;
                written += 1;
            }
            UserConfigAction::BackupAndReplace { backup_path } => {
                refuse_symlink_if_present(&dest_path)?;
                refuse_symlink_if_present(backup_path)?;
                fs::copy(&dest_path, backup_path).map_err(|e| {
                    format!("Failed to create backup {}: {e}", backup_path.display())
                })?;
                atomic_write_regular_file(&dest_path, &rendered.content)?;
                backed_up += 1;
                written += 1;
            }
        }
    }

    Ok(format!(
        "Deployed Hyprland + Noctalia v5 config into {} ({written} written, {backed_up} backed up with .bak, {skipped} user-owned preserved).",
        config_root.display()
    ))
}

/// Deploys a user-space curated app config (`mangohud`, `gamemode`) under `$HOME/.config`
/// with automatic `.bak-<timestamp>` backups for existing user files.
pub fn deploy_curated_app_config(home: &Path, app_id: &str) -> Result<String, String> {
    let config_root = home.join(".config");
    let stamp = utc_backup_stamp();
    let files = curated::render_curated_app_user_configs(app_id)?;
    let plan = curated::plan_user_config_deploy(&config_root, &files, &stamp, true, false)?;

    let mut written = 0usize;
    let mut backed_up = 0usize;

    for (planned, rendered) in plan.files.iter().zip(files.iter()) {
        let dest_path = config_root.join(&planned.rel_path);
        match &planned.action {
            UserConfigAction::Unchanged | UserConfigAction::SkipUserOwned { .. } => {}
            UserConfigAction::Create | UserConfigAction::UpdateManaged => {
                atomic_write_regular_file(&dest_path, &rendered.content)?;
                written += 1;
            }
            UserConfigAction::BackupAndReplace { backup_path } => {
                refuse_symlink_if_present(&dest_path)?;
                refuse_symlink_if_present(backup_path)?;
                fs::copy(&dest_path, backup_path).map_err(|e| {
                    format!("Failed to create backup {}: {e}", backup_path.display())
                })?;
                atomic_write_regular_file(&dest_path, &rendered.content)?;
                backed_up += 1;
                written += 1;
            }
        }
    }

    let label = curated::curated_config_profile(app_id)
        .map(|p| p.title)
        .unwrap_or(app_id);
    if written == 0 {
        Ok(format!("{label} is already up to date."))
    } else if backed_up > 0 {
        Ok(format!(
            "Applied {label} ({written} written, {backed_up} backed up with .bak)."
        ))
    } else {
        Ok(format!("Applied {label} ({written} written)."))
    }
}

// ------------------------------------------------------------------ Live CachyOS Mirror & Staging (core delegation)

fn resolve_staging_base_dir(xdg_cache_home: Option<&str>, home: Option<&str>) -> PathBuf {
    if let Some(xdg) = xdg_cache_home.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return p.join("debian-update").join("stage");
        }
    }
    if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(h);
        if p.is_absolute() {
            return p.join(".cache").join("debian-update").join("stage");
        }
    }
    std::env::temp_dir().join("debian-update-stage")
}

fn ensure_private_dir_no_symlink(dir: &Path, enforce_mode_0700: bool) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "Refusing symlink or non-directory staging parent {}",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Err(create_err) = fs::create_dir(dir)
                && create_err.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(format!(
                    "Cannot create staging parent {}: {create_err}",
                    dir.display()
                ));
            }
            let meta = fs::symlink_metadata(dir)
                .map_err(|err| format!("Cannot inspect staging parent {}: {err}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "Refusing symlink or non-directory staging parent {}",
                    dir.display()
                ));
            }
        }
        Err(e) => {
            return Err(format!(
                "Cannot inspect staging parent {}: {e}",
                dir.display()
            ));
        }
    }
    if enforce_mode_0700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Cannot enforce 0700 on {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn create_private_temp_staging_in(stage_root: &Path, label: &str) -> Result<PathBuf, String> {
    let clean_label = label.trim();
    if clean_label.is_empty()
        || clean_label.len() > 64
        || !clean_label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Invalid staging label: {label:?}"));
    }

    // Ensure parent chain exists without following symlinks on owned cache/stage parents.
    if let Some(parent) = stage_root.parent() {
        if let Some(grandparent) = parent.parent()
            && !grandparent.exists()
        {
            fs::create_dir_all(grandparent)
                .map_err(|e| format!("Cannot create cache root {}: {e}", grandparent.display()))?;
        }
        let own_parent = parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "debian-update");
        ensure_private_dir_no_symlink(parent, own_parent)?;
    }
    ensure_private_dir_no_symlink(stage_root, true)?;

    let pid = std::process::id();
    for attempt in 0u64..64 {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u32(pid);
        hasher.write_u64(seq);
        hasher.write_u128(nanos);
        hasher.write_u64(attempt);
        let rand_hex = hasher.finish();

        let dir = stage_root.join(format!(
            "{clean_label}-{pid}-{seq}-{nanos:x}-{rand_hex:016x}"
        ));
        match fs::create_dir(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir).map_err(|e| {
                    format!("Cannot verify staging directory {}: {e}", dir.display())
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "Refusing unexpected non-directory staging path {}",
                        dir.display()
                    ));
                }
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("Cannot enforce 0700 on {}: {e}", dir.display()))?;
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Cannot create staging directory {}: {e}",
                    dir.display()
                ));
            }
        }
    }

    Err(format!(
        "Exhausted unique staging directory attempts under {}",
        stage_root.display()
    ))
}

fn create_private_temp_staging(label: &str) -> Result<PathBuf, String> {
    let xdg_cache = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    let stage_root = resolve_staging_base_dir(xdg_cache.as_deref(), home.as_deref());
    create_private_temp_staging_in(&stage_root, label)
}

/// Default Debian sid shared-library ABI baseline for kbuild ELF64 auditing.
pub fn default_debian_host_abi() -> HostAbiBaseline {
    let available_sonames: BTreeSet<String> = [
        "libc.so.6",
        "libm.so.6",
        "libelf.so.1",
        "libz.so.1",
        "libcrypto.so.3",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    HostAbiBaseline {
        max_glibc_minor: 43,
        available_sonames,
    }
}

/// Probes CachyOS mirrors passively in tier-locked [`CpuLevel::repo_priority`] order by delegating
/// directly to [`cachyos_mirror::fetch_kernel_repo_indexes_with_failover`] (with `.db.sig` GPG
/// verification and silent mirror failover), [`cachyos_mirror::build_kernel_catalogs`], and
/// [`cachyos::select_best_kernel_set`].
pub fn probe_cachyos_mirror(
    runner: &dyn CommandRunner,
    cpu_level: CpuLevel,
    track: CachyOsTrack,
) -> Result<CachyOsMirrorStatus, String> {
    let staging = create_private_temp_staging("probe")?;
    let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
    let res = (|| -> Result<CachyOsMirrorStatus, String> {
        let indexes = cachyos_mirror::fetch_kernel_repo_indexes_with_failover(
            runner,
            &preferred_mirrors,
            cpu_level,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            &staging,
        )?;
        let (catalogs, _) = cachyos_mirror::build_kernel_catalogs(&indexes)?;
        let core_track = track.to_core_track();
        let selected = cachyos::select_best_kernel_set(
            cpu_level,
            &core_track,
            NvidiaModuleRequirement::None,
            &catalogs,
        )?;
        let mirror_url = indexes
            .iter()
            .find(|i| i.repo == selected.repo)
            .map(|i| format!("{}{}.db", i.base_url, i.repo))
            .unwrap_or_else(|| {
                cachyos_mirror::repo_db_url(cachyos_mirror::DEFAULT_CACHYOS_MIRROR, &selected.repo)
                    .unwrap_or_default()
            });
        Ok(CachyOsMirrorStatus {
            track,
            winning_repo: selected.repo,
            version: selected.version,
            package_name: selected.kernel.name,
            mirror_url,
            fallback_used: selected.fallback_used,
            selection_reason: selected.reason,
        })
    })();
    let _ = fs::remove_dir_all(&staging);
    res
}

fn fetch_all_nvidia_repo_indexes(
    runner: &dyn CommandRunner,
    preferred_mirrors: &[String],
    host_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
) -> Result<Vec<MirrorRepoIndex>, String> {
    let mut indexes = cachyos_mirror::fetch_kernel_repo_indexes_with_failover(
        runner,
        preferred_mirrors,
        host_level,
        keyring_path,
        staging_dir,
    )?;
    let seen: BTreeSet<String> = indexes.iter().map(|i| i.repo.clone()).collect();
    for &extra in cachyos_mirror::extra_repos_for_cpu(host_level) {
        if seen.contains(extra) {
            continue;
        }
        if let Ok(idx) = cachyos_mirror::fetch_repo_db_verified_with_failover(
            runner,
            preferred_mirrors,
            host_level,
            extra,
            keyring_path,
            staging_dir,
        ) {
            indexes.push(idx);
        }
    }
    Ok(indexes)
}

fn ensure_cachyos_baseline_repo_index(
    runner: &dyn CommandRunner,
    preferred_mirrors: &[String],
    host_level: CpuLevel,
    keyring_path: &Path,
    db_root: &Path,
    indexes: &mut Vec<MirrorRepoIndex>,
) -> Result<(), String> {
    if indexes.iter().any(|i| i.repo == "cachyos") {
        return Ok(());
    }
    let idx = cachyos_mirror::fetch_repo_db_verified_with_failover(
        runner,
        preferred_mirrors,
        host_level,
        "cachyos",
        keyring_path,
        db_root,
    )?;
    indexes.push(idx);
    Ok(())
}

/// Filters installed kernels before planning the companion NVIDIA suite during a CachyOS kernel
/// bundle upgrade. Keeps all non-CachyOS (stock Debian/Ubuntu) and other-track kernels intact so
/// stock kernels still trigger `needs_dkms = true` and the single consolidated DKMS pass, while
/// excluding older installed CachyOS kernels of the same track whose version differs from the
/// newly staged `staged_version` (whose prebuilt module was already staged in `kern_bundle`).
pub(crate) fn filter_installed_kernels_for_cachyos_nvidia_suite(
    installed_kernels: Vec<KernelRelease>,
    staged_track: CachyOsTrack,
    staged_version: &str,
    staged_release: Option<&str>,
) -> Vec<KernelRelease> {
    let staged_flavor = staged_track
        .package_name()
        .strip_prefix("linux-")
        .unwrap_or("cachyos");
    let staged_parsed_ver = staged_release
        .and_then(KernelRelease::parse)
        .map(|k| k.version);
    installed_kernels
        .into_iter()
        .filter(|k| match cachyos::classify_kernel(k) {
            cachyos::KernelKind::CachyOs(flavor) if flavor == staged_flavor => {
                staged_release.is_some_and(|rel| k.release == rel)
                    || k.version == staged_version
                    || staged_parsed_ver
                        .as_deref()
                        .is_some_and(|sv| k.version == sv)
            }
            _ => true,
        })
        .collect()
}

fn sum_staging_download_bytes(dir: &Path, extensions: &[&str], depth: usize) -> u64 {
    if depth > 3 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let skip = path.file_name().and_then(|n| n.to_str()).is_some_and(|name| {
                matches!(
                    name,
                    "src"
                        | "usr"
                        | "etc"
                        | "opt"
                        | "lib"
                        | "var"
                        | "boot"
                        | "DEBIAN"
                        | "pkg-root"
                        | "extract"
                        | "deb-abi-inspect"
                        | "chroot"
                )
            });
            if !skip {
                total = total.saturating_add(sum_staging_download_bytes(
                    &path,
                    extensions,
                    depth + 1,
                ));
            }
        } else if meta.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && extensions.iter().any(|ext| name.ends_with(ext))
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Polls `watch_dir` recursively (bounded shallow walk, skipping unpacked `src`/`usr`/`etc`
/// trees) every `350ms` until `stop` is set, emitting live [`Event::DownloadSpeed`] updates
/// whenever downloaded bytes matching `extensions` grow.
pub(crate) fn spawn_staging_download_speed_watcher(
    watch_dir: &Path,
    extensions: &'static [&'static str],
    tx: Sender<ActionEvent>,
    stop: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    if extensions.is_empty() {
        return None;
    }
    let root = watch_dir.to_path_buf();
    Some(thread::spawn(move || {
        let mut first_growth_at: Option<Instant> = None;
        let mut idle_since = Instant::now();
        let mut last_sample_bytes = 0u64;
        let mut last_sample_at = Instant::now();
        let mut max_bytes_seen = 0u64;

        while !stop.load(Ordering::Relaxed) {
            for _ in 0..7 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();
            let cur_bytes = sum_staging_download_bytes(&root, extensions, 0);
            max_bytes_seen = max_bytes_seen.max(cur_bytes);
            if cur_bytes == 0 && first_growth_at.is_none() {
                idle_since = now;
            }
            if cur_bytes > last_sample_bytes {
                first_growth_at.get_or_insert(idle_since);
                let delta = cur_bytes - last_sample_bytes;
                let dt = now
                    .saturating_duration_since(last_sample_at)
                    .as_secs_f64()
                    .max(0.05);
                let bps = (delta as f64 / dt) as u64;
                let _ = tx.send(ActionEvent::HelperProgress(Event::DownloadSpeed {
                    bytes_per_sec: bps.max(1),
                    final_rate: false,
                }));
                last_sample_bytes = cur_bytes;
                last_sample_at = now;
            }
        }

        let final_bytes = max_bytes_seen.max(sum_staging_download_bytes(&root, extensions, 0));
        if final_bytes > 0
            && let Some(t0) = first_growth_at
        {
            let elapsed = Instant::now().saturating_duration_since(t0);
            if elapsed >= Duration::from_millis(150) {
                let avg_bps = (final_bytes as f64 / elapsed.as_secs_f64()) as u64;
                let _ = tx.send(ActionEvent::HelperProgress(Event::DownloadSpeed {
                    bytes_per_sec: avg_bps.max(1),
                    final_rate: true,
                }));
            }
        }
    }))
}

struct StagingSpeedWatcherGuard {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl StagingSpeedWatcherGuard {
    fn start(
        watch_dir: &Path,
        extensions: &'static [&'static str],
        tx: Option<&Sender<ActionEvent>>,
    ) -> Option<Self> {
        let sender = tx?;
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_staging_download_speed_watcher(
            watch_dir,
            extensions,
            sender.clone(),
            Arc::clone(&stop),
        )?;
        Some(Self {
            stop,
            handle: Some(handle),
        })
    }

    fn finish(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for StagingSpeedWatcherGuard {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// Stages a CachyOS kernel `.deb` bundle unprivileged via
/// [`cachyos_mirror::stage_cachyos_kernel_bundle`] and applies it via
/// `HelperRequest::ApplyCachyosBundle`.
///
/// **Atomic NVIDIA Master guarantee:** When a supported NVIDIA PCI GPU is detected on the host,
/// this automatically stages BOTH the CachyOS kernel + matching prebuilt NVIDIA kernel module
/// (`linux-cachyos-nvidia-open` / `580xx`) AND the full CachyOS NVIDIA Master suite
/// (`cachyos-nvidia-userspace-norse`, optional `:i386` runtime, and `cachyos-nvidia-*-dkms-norse`)
/// into ONE SHA-256 locked manifest and applies them in a single atomic helper transaction.
///
/// When `respect_gate` is `true` and the required gate(s) (constant + `/etc/debian-update/drill`)
/// are closed, returns [`HelperExitKind::GateClosed`] without downloading archives.
pub fn stage_and_apply_cachyos_kernel(
    runner: &dyn CommandRunner,
    host_level: CpuLevel,
    track: CachyOsTrack,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
) -> HelperRunOutcome {
    stage_and_apply_cachyos_kernel_with_progress(
        runner,
        host_level,
        track,
        keyring_path,
        staging_dir,
        respect_gate,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_and_apply_cachyos_kernel_with_progress(
    runner: &dyn CommandRunner,
    host_level: CpuLevel,
    track: CachyOsTrack,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    tx: Option<&Sender<ActionEvent>>,
    active_pid: Option<&Arc<Mutex<Option<u32>>>>,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> HelperRunOutcome {
    let modal_title = if track == CachyOsTrack::Eac {
        "Setting up CachyOS EAC mode".to_owned()
    } else {
        format!("Installing CachyOS ({})", track.label())
    };
    let report = |pct: u8, ceiling: u8, step: &str| {
        if let Some(sender) = tx {
            let _ = sender.send(ActionEvent::ModalProgress {
                title: modal_title.clone(),
                step: step.to_owned(),
                percent: pct,
                soft_ceiling: ceiling,
            });
        }
    };

    let verb = if track == CachyOsTrack::Eac {
        HelperVerb::EacSetupGrub
    } else {
        HelperVerb::ApplyCachyosBundle
    };
    let sysroot = SysRoot::real();
    let gpus = nvidia::probe_pci_gpus(&sysroot);
    let nv_offer = match nvidia::advise_driver_for_hardware(&gpus) {
        RustGuardDriverAdvice::Offer { offer, .. } => Some(offer),
        _ => None,
    };

    if respect_gate && !KERNEL_INSTALL_OPEN && !is_helper_verb_open(verb, &live_gate_root()) {
        let msg = format!(
            "CachyOS {} kernel bundle staging and installation ('apply-cachyos-bundle') is ready, but 'kernel-install' is currently in read-only mode (open via /etc/debian-update/drill for live drills).",
            track.label()
        );
        return HelperRunOutcome {
            verb,
            exit: HelperExitKind::GateClosed(msg.clone()),
            events: Vec::new(),
            stderr: msg,
        };
    }

    report(
        10,
        19,
        "Preparing CachyOS OpenPGP keyring and private staging directory...",
    );
    let resolved_keyring =
        match cachyos::resolve_or_materialize_cachyos_keyring(keyring_path, staging_dir) {
            Ok(p) => p,
            Err(err) => {
                return HelperRunOutcome {
                    verb,
                    exit: HelperExitKind::Failed {
                        code: None,
                        message: format!("Failed to prepare CachyOS keyring: {err}"),
                    },
                    events: Vec::new(),
                    stderr: err,
                };
            }
        };

    let speed_watcher = StagingSpeedWatcherGuard::start(staging_dir, &[".pkg.tar.zst"], tx);
    let staged: Result<(PathBuf, String), String> = (|| {
        let core_track = track.to_core_track();
        let host_abi = default_debian_host_abi();

        if let Some(offer) = nv_offer {
            // Atomic combined bundle: CachyOS kernel + headers + matching prebuilt NVIDIA module
            // + CachyOS NVIDIA Master userspace (amd64 + optional i386) + DKMS source in ONE manifest.
            let db_dir = staging_dir.join("db");
            let kern_dir = staging_dir.join("kernel");
            let nv_dir = staging_dir.join("nvidia");
            for d in [&db_dir, &kern_dir, &nv_dir] {
                fs::create_dir_all(d)
                    .map_err(|e| format!("failed to create staging dir {}: {e}", d.display()))?;
                fs::set_permissions(d, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("failed to chmod {}: {e}", d.display()))?;
            }

            report(
                20,
                36,
                "Querying CachyOS mirrors across compatible CPU tiers...",
            );
            let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
            let mut indexes = fetch_all_nvidia_repo_indexes(
                runner,
                &preferred_mirrors,
                host_level,
                &resolved_keyring,
                &db_dir,
            )?;
            if track == CachyOsTrack::Eac {
                ensure_cachyos_baseline_repo_index(
                    runner,
                    &preferred_mirrors,
                    host_level,
                    &resolved_keyring,
                    &db_dir,
                    &mut indexes,
                )?;
            }
            let (catalogs, sha_map) = cachyos_mirror::build_kernel_catalogs(&indexes)?;
            let nv_catalog = cachyos_mirror::extract_nvidia_suite_descriptors(
                host_level,
                offer.branch,
                &indexes,
            )?;
            let nv_req = match offer.branch {
                NvidiaDriverBranch::Open620 => NvidiaModuleRequirement::Open,
                NvidiaDriverBranch::Branch580xx => NvidiaModuleRequirement::Legacy580xx,
                NvidiaDriverBranch::Branch470xx => NvidiaModuleRequirement::None,
            };
            let selected =
                cachyos::select_best_kernel_set(host_level, &core_track, nv_req, &catalogs)?;
            report(
                37,
                56,
                &format!(
                    "Downloading & verifying {} {} + prebuilt NVIDIA module ({})...",
                    selected.kernel.name, selected.version, selected.repo
                ),
            );
            let kern_cfg = KernelStageConfig {
                host_level,
                selected: &selected,
                expected_sha256: &sha_map,
                keyring_path: &resolved_keyring,
                staging_dir: &kern_dir,
                host_abi: &host_abi,
                deb_compression: TarCompression::Zstd,
                nvidia_driver_version: Some(&nv_catalog.driver_version),
                nvidia_branch: Some(offer.branch),
            };
            let kern_bundle = cachyos_mirror::stage_cachyos_kernel_bundle(runner, &kern_cfg)?;

            let eac_runtime_deb = if track == CachyOsTrack::Eac {
                let eac_dir = staging_dir.join("eac-runtime");
                fs::create_dir_all(&eac_dir).map_err(|e| {
                    format!("failed to create staging dir {}: {e}", eac_dir.display())
                })?;
                fs::set_permissions(&eac_dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("failed to chmod {}: {e}", eac_dir.display()))?;
                report(
                    57,
                    63,
                    "Downloading & verifying CachyOS EAC CA certificate & signed systemd-boot...",
                );
                let eac_cfg = EacRuntimeStageConfig {
                    host_level,
                    repos: &indexes,
                    keyring_path: &resolved_keyring,
                    staging_dir: &eac_dir,
                    deb_compression: TarCompression::Zstd,
                };
                Some(cachyos_mirror::stage_cachyos_eac_runtime_deb(
                    runner, &eac_cfg,
                )?)
            } else {
                None
            };

            report(
                64,
                77,
                &format!(
                    "Downloading & repackaging CachyOS NVIDIA {} userspace & DKMS...",
                    nv_catalog.driver_version
                ),
            );
            let include_i386 = nvidia::check_i386_readiness(runner, &[])
                .map(|s| s.i386_enabled)
                .unwrap_or(false);
            let raw_installed_kernels =
                debian_update_core::kernel::installed(&sysroot).unwrap_or_default();
            let installed_kernels = filter_installed_kernels_for_cachyos_nvidia_suite(
                raw_installed_kernels,
                track,
                &selected.version,
                kern_bundle.kernel_release.as_deref(),
            );
            let nv_plan = nvidia::plan_approved_nvidia_suite(
                &gpus,
                host_level,
                &nv_catalog.driver_version,
                &installed_kernels,
                include_i386,
                false,
            )?;
            let nv_resolved = cachyos_mirror::resolve_nvidia_suite_plan(&nv_plan, &indexes)?;
            let nv_cfg = NvidiaStageConfig {
                host_level,
                plan: &nv_plan,
                resolved: &nv_resolved,
                keyring_path: &resolved_keyring,
                staging_dir: &nv_dir,
                deb_compression: TarCompression::Zstd,
            };
            let nv_bundle = cachyos_mirror::stage_nvidia_bundle(runner, &nv_cfg)?;

            report(
                78,
                83,
                "Verifying Footprint Guard & locking SHA-256 bundle manifest...",
            );
            // Merge built .debs into one deduplicated SHA-256 locked manifest so apt-get applies
            // kernel + prebuilt module + optional EAC runtime + userspace + DKMS atomically.
            let mut seen_names: BTreeSet<String> = BTreeSet::new();
            let mut entries: Vec<BundleArtifactEntry> = Vec::new();
            for deb in kern_bundle
                .built_debs
                .iter()
                .chain(eac_runtime_deb.iter())
                .chain(nv_bundle.built_debs.iter())
            {
                let key = deb
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_owned)
                    .unwrap_or_else(|| deb.path.display().to_string());
                if seen_names.insert(key) {
                    entries.push(BundleArtifactEntry::from(deb));
                }
            }
            let manifest_path = staging_dir.join("combined-cachyos-bundle.manifest.json");
            let manifest = debbuild::write_bundle_manifest(&manifest_path, &entries)
                .map_err(|e| format!("failed to write combined bundle manifest: {e}"))?;
            Ok((manifest.path, manifest.sha256))
        } else {
            report(
                20,
                44,
                "Querying CachyOS mirrors across compatible CPU tiers...",
            );
            let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
            let mut indexes = cachyos_mirror::fetch_kernel_repo_indexes_with_failover(
                runner,
                &preferred_mirrors,
                host_level,
                &resolved_keyring,
                staging_dir,
            )?;
            if track == CachyOsTrack::Eac {
                ensure_cachyos_baseline_repo_index(
                    runner,
                    &preferred_mirrors,
                    host_level,
                    &resolved_keyring,
                    staging_dir,
                    &mut indexes,
                )?;
            }
            let (catalogs, sha_map) = cachyos_mirror::build_kernel_catalogs(&indexes)?;
            let selected = cachyos::select_best_kernel_set(
                host_level,
                &core_track,
                NvidiaModuleRequirement::None,
                &catalogs,
            )?;
            report(
                45,
                70,
                &format!(
                    "Downloading, verifying & repackaging {} {} ({})...",
                    selected.kernel.name, selected.version, selected.repo
                ),
            );
            let cfg = KernelStageConfig {
                host_level,
                selected: &selected,
                expected_sha256: &sha_map,
                keyring_path: &resolved_keyring,
                staging_dir,
                host_abi: &host_abi,
                deb_compression: TarCompression::Zstd,
                nvidia_driver_version: None,
                nvidia_branch: None,
            };
            let b = cachyos_mirror::stage_cachyos_kernel_bundle(runner, &cfg)?;
            if track == CachyOsTrack::Eac {
                let eac_dir = staging_dir.join("eac-runtime");
                fs::create_dir_all(&eac_dir).map_err(|e| {
                    format!("failed to create staging dir {}: {e}", eac_dir.display())
                })?;
                fs::set_permissions(&eac_dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("failed to chmod {}: {e}", eac_dir.display()))?;
                report(
                    71,
                    82,
                    "Downloading & verifying CachyOS EAC CA certificate & signed systemd-boot...",
                );
                let eac_cfg = EacRuntimeStageConfig {
                    host_level,
                    repos: &indexes,
                    keyring_path: &resolved_keyring,
                    staging_dir: &eac_dir,
                    deb_compression: TarCompression::Zstd,
                };
                let eac_runtime_deb =
                    cachyos_mirror::stage_cachyos_eac_runtime_deb(runner, &eac_cfg)?;
                let mut entries: Vec<BundleArtifactEntry> =
                    b.built_debs.iter().map(BundleArtifactEntry::from).collect();
                entries.push(BundleArtifactEntry::from(&eac_runtime_deb));
                let manifest_path = staging_dir.join("combined-cachyos-eac-bundle.manifest.json");
                let manifest = debbuild::write_bundle_manifest(&manifest_path, &entries)
                    .map_err(|e| format!("failed to write EAC bundle manifest: {e}"))?;
                Ok((manifest.path, manifest.sha256))
            } else {
                Ok((b.manifest.path, b.manifest.sha256))
            }
        }
    })();
    if let Some(w) = speed_watcher {
        w.finish();
    }

    let (manifest_path, manifest_sha256) = match staged {
        Ok(m) => m,
        Err(err) => {
            return HelperRunOutcome {
                verb,
                exit: HelperExitKind::Failed {
                    code: None,
                    message: format!("Failed to stage CachyOS kernel bundle: {err}"),
                },
                events: Vec::new(),
                stderr: err,
            };
        }
    };

    let apply_step = if track == CachyOsTrack::Eac {
        "Installing CachyOS EAC bundle (preserving upstream signatures) & staging ESP..."
    } else {
        "Installing atomic bundle, signing MOK, and updating initramfs & GRUB..."
    };
    report(84, 98, apply_step);
    let req = if track == CachyOsTrack::Eac {
        HelperRequest::EacSetupGrub {
            manifest_path,
            manifest_sha256,
            allow_grub_shimless: false,
            ack_recovery_keys: false,
        }
    } else {
        HelperRequest::ApplyCachyosBundle {
            manifest_path,
            manifest_sha256,
        }
    };
    if let (Some(sender), Some(pid_slot), Some(cancel)) = (tx, active_pid, cancel_flag) {
        run_helper_streaming(&req, sender, pid_slot, cancel)
    } else {
        run_helper_sync(runner, &req, respect_gate)
    }
}

/// Stages an NVIDIA driver `.deb` bundle unprivileged via
/// [`cachyos_mirror::extract_nvidia_suite_descriptors`],
/// [`nvidia::plan_approved_nvidia_suite`],
/// [`cachyos_mirror::resolve_nvidia_suite_plan`], and
/// [`cachyos_mirror::stage_nvidia_bundle`], then applies it via
/// `HelperRequest::ApplyCachyosBundle`.
///
/// Works identically for standalone Debian stock kernels and hybrid CachyOS + Debian hosts.
#[allow(clippy::too_many_arguments)]
pub fn stage_and_apply_nvidia_bundle(
    runner: &dyn CommandRunner,
    host_level: CpuLevel,
    gpus: &[PciNvidiaGpu],
    installed_kernels: &[KernelRelease],
    include_i386: bool,
    allow_legacy_470xx: bool,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
) -> HelperRunOutcome {
    stage_and_apply_nvidia_bundle_with_progress(
        runner,
        host_level,
        gpus,
        installed_kernels,
        include_i386,
        allow_legacy_470xx,
        keyring_path,
        staging_dir,
        respect_gate,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_and_apply_nvidia_bundle_with_progress(
    runner: &dyn CommandRunner,
    host_level: CpuLevel,
    gpus: &[PciNvidiaGpu],
    installed_kernels: &[KernelRelease],
    include_i386: bool,
    allow_legacy_470xx: bool,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    tx: Option<&Sender<ActionEvent>>,
    active_pid: Option<&Arc<Mutex<Option<u32>>>>,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> HelperRunOutcome {
    let report = |pct: u8, ceiling: u8, step: &str| {
        if let Some(sender) = tx {
            let _ = sender.send(ActionEvent::ModalProgress {
                title: "Updating CachyOS NVIDIA driver".to_owned(),
                step: step.to_owned(),
                percent: pct,
                soft_ceiling: ceiling,
            });
        }
    };
    let verb = HelperVerb::ApplyCachyosBundle;

    let advice = nvidia::advise_driver_for_hardware(gpus);
    let offer = match advice {
        RustGuardDriverAdvice::Offer { offer, .. } => offer,
        RustGuardDriverAdvice::NoNvidiaGpu => {
            let msg = "No NVIDIA PCI graphics hardware detected.".to_owned();
            return HelperRunOutcome {
                verb,
                exit: HelperExitKind::Failed {
                    code: None,
                    message: msg.clone(),
                },
                events: Vec::new(),
                stderr: msg,
            };
        }
        RustGuardDriverAdvice::RefuseUseNouveau { reason, .. }
        | RustGuardDriverAdvice::BlockedIncompatibleMix { reason, .. } => {
            return HelperRunOutcome {
                verb,
                exit: HelperExitKind::Failed {
                    code: None,
                    message: reason.clone(),
                },
                events: Vec::new(),
                stderr: reason,
            };
        }
    };

    let gate_root = live_gate_root();
    let nvidia_gate_open = NVIDIA_INSTALL_OPEN
        || gates::decide(
            gates::Group::NvidiaInstall,
            gates::Context::Explicit,
            || gates::read_drill(&gate_root, gates::Day::today()),
        )
        .open;
    if respect_gate && (!nvidia_gate_open || !is_helper_verb_open(verb, &gate_root)) {
        let msg = format!(
            "RustGuard-approved NVIDIA {} bundle staging ('stage_nvidia_bundle' + 'apply-cachyos-bundle') is ready, but 'nvidia-install'/'kernel-install' is currently in read-only mode (open via /etc/debian-update/drill for live drills).",
            offer.label
        );
        return HelperRunOutcome {
            verb,
            exit: HelperExitKind::GateClosed(msg.clone()),
            events: Vec::new(),
            stderr: msg,
        };
    }

    let speed_watcher = StagingSpeedWatcherGuard::start(staging_dir, &[".pkg.tar.zst"], tx);
    let staged: Result<StagedBundleResult, String> = (|| {
        report(
            15,
            39,
            "Querying CachyOS mirrors for NVIDIA driver suite...",
        );
        let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
        let indexes = fetch_all_nvidia_repo_indexes(
            runner,
            &preferred_mirrors,
            host_level,
            keyring_path,
            staging_dir,
        )?;
        let catalog =
            cachyos_mirror::extract_nvidia_suite_descriptors(host_level, offer.branch, &indexes)?;
        report(
            40,
            59,
            &format!(
                "Planning & resolving CachyOS NVIDIA {} suite...",
                catalog.driver_version
            ),
        );
        let plan = nvidia::plan_approved_nvidia_suite(
            gpus,
            host_level,
            &catalog.driver_version,
            installed_kernels,
            include_i386,
            allow_legacy_470xx,
        )?;
        let resolved = cachyos_mirror::resolve_nvidia_suite_plan(&plan, &indexes)?;
        report(
            60,
            81,
            &format!(
                "Downloading & repackaging CachyOS NVIDIA {} .deb bundle...",
                catalog.driver_version
            ),
        );
        let cfg = NvidiaStageConfig {
            host_level,
            plan: &plan,
            resolved: &resolved,
            keyring_path,
            staging_dir,
            deb_compression: TarCompression::Zstd,
        };
        cachyos_mirror::stage_nvidia_bundle(runner, &cfg)
    })();
    if let Some(w) = speed_watcher {
        w.finish();
    }

    let bundle = match staged {
        Ok(b) => b,
        Err(err) => {
            return HelperRunOutcome {
                verb,
                exit: HelperExitKind::Failed {
                    code: None,
                    message: format!("Failed to stage NVIDIA driver bundle: {err}"),
                },
                events: Vec::new(),
                stderr: err,
            };
        }
    };

    report(82, 98, "Applying NVIDIA bundle & DKMS pass...");
    let req = HelperRequest::ApplyCachyosBundle {
        manifest_path: bundle.manifest.path,
        manifest_sha256: bundle.manifest.sha256,
    };
    if let (Some(sender), Some(pid_slot), Some(cancel)) = (tx, active_pid, cancel_flag) {
        run_helper_streaming(&req, sender, pid_slot, cancel)
    } else {
        run_helper_sync(runner, &req, respect_gate)
    }
}

// ------------------------------------------------------------------ Curated 1-click installers

/// Selected Debian `amd64` `.deb` release asset from the upstream LACT GitHub Releases API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LactReleaseAsset {
    /// Upstream GitHub release tag (e.g. `"v0.7.4"`).
    pub tag_name: String,
    /// Validated `.deb` asset filename.
    pub asset_name: String,
    /// Allowlisted HTTPS download URL.
    pub download_url: String,
}

fn failed_helper_outcome(
    verb: HelperVerb,
    message: String,
    events: Vec<Event>,
) -> HelperRunOutcome {
    HelperRunOutcome {
        verb,
        exit: HelperExitKind::Failed {
            code: None,
            message: message.clone(),
        },
        events,
        stderr: message,
    }
}

fn validate_https_url_with_hosts(raw: &str, allowed_hosts: &[&str]) -> Result<(), String> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 2048 {
        return Err("URL must be 1..=2048 bytes.".to_owned());
    }
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URL contains whitespace or control characters.".to_owned());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(format!("URL must use https://: {url}"));
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => return Err(format!("URL is missing a path: {url}")),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return Err(format!(
            "URL authority must not contain userinfo or custom ports: {url}"
        ));
    }
    let host_lower = authority.to_ascii_lowercase();
    if !allowed_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host_lower))
    {
        return Err(format!(
            "URL host {authority:?} is not in the GitHub allowlist."
        ));
    }
    let path_only = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_query);
    if path_only.len() <= 1 || path_only.split('/').any(|seg| seg == "..") {
        return Err(format!("URL path is invalid or contains traversal: {url}"));
    }
    Ok(())
}

/// Validates that `raw` is a clean HTTPS URL pointing strictly to an allowlisted GitHub host for
/// LACT release metadata or `.deb` asset downloads.
pub fn validate_lact_https_url(raw: &str) -> Result<(), String> {
    validate_https_url_with_hosts(raw, LACT_ALLOWED_HOSTS)
}

fn is_safe_deb_asset_filename(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".deb") else {
        return false;
    };
    if stem.is_empty() || stem.starts_with('-') || stem.starts_with('.') || name.len() > 200 {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'~'))
}

fn score_lact_asset_for_distro(lower: &str, profile: &DistroProfile) -> i32 {
    if profile.kind.is_ubuntu_family() || profile.base.is_ubuntu_base() {
        if lower.contains("ubuntu-26")
            || lower.contains("ubuntu26")
            || lower.contains("resolute")
            || lower.contains("stonking")
        {
            if matches!(
                profile.base,
                DebianBase::UbuntuResolute2604 | DebianBase::UbuntuStonking2610
            ) {
                450
            } else {
                300
            }
        } else if lower.contains("ubuntu-24")
            || lower.contains("ubuntu24")
            || lower.contains("noble")
        {
            if profile.base == DebianBase::UbuntuNoble2404 {
                450
            } else if matches!(
                profile.base,
                DebianBase::UbuntuResolute2604
                    | DebianBase::UbuntuStonking2610
                    | DebianBase::UbuntuInterim25xx
            ) {
                400
            } else {
                300
            }
        } else if lower.contains("ubuntu-25") || lower.contains("ubuntu25") {
            if profile.base == DebianBase::UbuntuInterim25xx {
                450
            } else {
                360
            }
        } else if lower.contains("ubuntu-22")
            || lower.contains("ubuntu22")
            || lower.contains("jammy")
        {
            if profile.base == DebianBase::UbuntuJammy2204 {
                450
            } else {
                280
            }
        } else if lower.contains("ubuntu") {
            350
        } else if lower.contains("debian-13")
            || lower.contains("debian13")
            || lower.contains("trixie")
        {
            200
        } else if lower.contains("debian-sid")
            || lower.contains("debian_sid")
            || lower.contains("sid")
        {
            180
        } else if lower.contains("debian-12")
            || lower.contains("debian12")
            || lower.contains("bookworm")
        {
            150
        } else if lower.contains("debian") {
            120
        } else {
            50
        }
    } else if lower.contains("debian-13") || lower.contains("debian13") || lower.contains("trixie")
    {
        400
    } else if lower.contains("debian-sid") || lower.contains("debian_sid") || lower.contains("sid")
    {
        350
    } else if lower.contains("debian-12")
        || lower.contains("debian12")
        || lower.contains("bookworm")
    {
        250
    } else if lower.contains("debian") {
        200
    } else if lower.contains("ubuntu-24") || lower.contains("ubuntu24") || lower.contains("noble") {
        150
    } else if lower.contains("ubuntu") {
        100
    } else {
        50
    }
}

fn select_lact_amd64_asset_with_scorer<F>(
    release_json: &str,
    score_distro: F,
) -> Result<LactReleaseAsset, String>
where
    F: Fn(&str) -> i32,
{
    if release_json.len() > LACT_MAX_JSON_BYTES {
        return Err(format!(
            "LACT GitHub release payload exceeds {LACT_MAX_JSON_BYTES} bytes."
        ));
    }
    let root: serde_json::Value = serde_json::from_str(release_json)
        .map_err(|e| format!("Invalid LACT GitHub release JSON: {e}"))?;
    let tag_name = root
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
        .ok_or_else(|| "LACT GitHub release JSON is missing a valid tag_name.".to_owned())?
        .to_owned();
    let assets = root
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "LACT GitHub release JSON is missing an assets array.".to_owned())?;

    let mut best: Option<(i32, LactReleaseAsset)> = None;
    for asset in assets {
        let Some(name) = asset.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        let Some(url) = asset
            .get("browser_download_url")
            .and_then(|v| v.as_str())
            .map(str::trim)
        else {
            continue;
        };
        if !is_safe_deb_asset_filename(name) {
            continue;
        }
        if validate_lact_https_url(url).is_err() {
            continue;
        }

        let lower = name.to_ascii_lowercase();
        // Never pick non-amd64 builds or debug symbol packages.
        if [
            "arm64", "aarch64", "armv7", "armhf", "i386", "i686", "ppc64", "riscv64", "s390x",
            "dbgsym",
        ]
        .iter()
        .any(|bad| lower.contains(bad))
        {
            continue;
        }
        if !lower.contains("amd64") && !lower.contains("x86_64") {
            continue;
        }

        let distro_score = score_distro(&lower);
        let variant_score = if lower.contains("headless") {
            0
        } else if lower.contains("gtk") || lower.contains("libadwaita") {
            60
        } else {
            40
        };

        let score = distro_score + variant_score;
        let candidate = LactReleaseAsset {
            tag_name: tag_name.clone(),
            asset_name: name.to_owned(),
            download_url: url.to_owned(),
        };
        let replace = match &best {
            None => true,
            Some((best_score, best_asset)) => {
                score > *best_score
                    || (score == *best_score && candidate.asset_name < best_asset.asset_name)
            }
        };
        if replace {
            best = Some((score, candidate));
        }
    }

    best.map(|(_, asset)| asset).ok_or_else(|| {
        format!("No compatible Debian/Ubuntu amd64 .deb asset found in LACT release {tag_name}.")
    })
}

/// Parses a GitHub `/releases/latest` JSON payload for `ilya-zlobintsev/LACT` and selects the best
/// Debian `amd64` `.deb` asset.
///
/// Preference order:
/// 1. `debian-13` / `trixie` -> `debian-sid` / `sid` -> `debian-12` / `bookworm` -> `debian` -> `ubuntu`.
/// 2. Full GUI/GTK (`libadwaita`/`gtk`/non-headless) preferred over `headless` (with `headless`
///    still accepted as a fallback when no GUI `.deb` is published).
/// 3. Strictly rejects `.rpm`, `.tar.*`, non-`amd64` architectures, unsafe filenames, and
///    non-allowlisted download hosts.
pub fn select_lact_debian_amd64_asset(release_json: &str) -> Result<LactReleaseAsset, String> {
    select_lact_amd64_asset_with_scorer(release_json, |lower| {
        if lower.contains("debian-13") || lower.contains("debian13") || lower.contains("trixie") {
            400
        } else if lower.contains("debian-sid")
            || lower.contains("debian_sid")
            || lower.contains("sid")
        {
            350
        } else if lower.contains("debian-12")
            || lower.contains("debian12")
            || lower.contains("bookworm")
        {
            250
        } else if lower.contains("debian") {
            200
        } else if lower.contains("ubuntu-24")
            || lower.contains("ubuntu24")
            || lower.contains("noble")
        {
            150
        } else if lower.contains("ubuntu") {
            100
        } else {
            50
        }
    })
}

/// Distro-aware variant of [`select_lact_debian_amd64_asset`], preferring Ubuntu 24.04/26.04/26.10
/// `.deb` builds on Ubuntu-family hosts (`Ubuntu`, `LinuxMint`, `PopOs`, `Zorin`) and Debian
/// builds (`debian-13` -> `debian-sid` -> `debian-12`) on Debian-family hosts.
pub fn select_lact_amd64_asset_for_distro(
    release_json: &str,
    profile: &DistroProfile,
) -> Result<LactReleaseAsset, String> {
    select_lact_amd64_asset_with_scorer(release_json, |lower| {
        score_lact_asset_for_distro(lower, profile)
    })
}

/// Unprivileged 1-click LACT staging + verified `HelperRequest::InstallLocalDeb` install flow
/// for the detected host distribution.
pub fn install_curated_lact_sync(
    runner: &dyn CommandRunner,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let profile = DistroProfile::detect(&SysRoot::real());
    install_curated_lact_for_distro_sync(runner, &profile, staging_dir, respect_gate, on_progress)
}

/// Distro-aware unprivileged 1-click LACT staging + verified `HelperRequest::InstallLocalDeb` flow.
pub fn install_curated_lact_for_distro_sync(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    if respect_gate {
        let root = live_gate_root();
        if !is_helper_verb_open(HelperVerb::InstallLocalDeb, &root) {
            let msg = format!(
                "LACT 1-click install is ready, but privileged execution is currently in read-only mode ({}).",
                gate_closed_message(HelperVerb::InstallLocalDeb)
            );
            return HelperRunOutcome {
                verb: HelperVerb::InstallLocalDeb,
                exit: HelperExitKind::GateClosed(msg.clone()),
                events: Vec::new(),
                stderr: msg,
            };
        }
    }

    if let Err(err) = validate_lact_https_url(LACT_RELEASES_API) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    on_progress("Checking latest LACT Debian release on GitHub...".to_owned());
    let api_cmd = Cmd::parsed(CURL_BIN)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            &LACT_MAX_JSON_BYTES.to_string(),
            "--connect-timeout",
            "15",
            "--max-time",
            &LACT_API_TIMEOUT.as_secs().to_string(),
            "--header",
            "Accept: application/vnd.github+json",
            "--header",
            "User-Agent: debian-update",
            "--",
            LACT_RELEASES_API,
        ])
        .timeout(LACT_API_TIMEOUT.saturating_add(Duration::from_secs(10)));

    let api_out = match runner.run(&api_cmd) {
        Ok(o) => o,
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Could not query LACT GitHub releases: {err}"),
                Vec::new(),
            );
        }
    };
    if api_out.timed_out || !api_out.success() {
        let detail = api_out.stderr_text();
        let msg = if detail.trim().is_empty() {
            format!(
                "Failed to query LACT GitHub releases (exit {:?}).",
                api_out.code
            )
        } else {
            format!("Failed to query LACT GitHub releases: {}", detail.trim())
        };
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, msg, Vec::new());
    }

    let asset = match select_lact_amd64_asset_for_distro(&api_out.stdout_text(), profile) {
        Ok(a) => a,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Downloading LACT {} ({})...",
        asset.tag_name, asset.asset_name
    ));
    let deb_path = staging_dir.join(&asset.asset_name);
    let dl_cmd = match cachyos_mirror::curl_fetch_to_file_cmd(
        &asset.download_url,
        &deb_path,
        LACT_MAX_DEB_BYTES,
        LACT_DOWNLOAD_TIMEOUT,
    ) {
        Ok(c) => c,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };
    let dl_out = match runner.run(&dl_cmd) {
        Ok(o) => o,
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Could not start LACT .deb download: {err}"),
                Vec::new(),
            );
        }
    };
    if dl_out.timed_out || !dl_out.success() {
        let detail = dl_out.stderr_text();
        let msg = if detail.trim().is_empty() {
            format!(
                "Failed to download LACT package {} (exit {:?}).",
                asset.asset_name, dl_out.code
            )
        } else {
            format!(
                "Failed to download LACT package {}: {}",
                asset.asset_name,
                detail.trim()
            )
        };
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, msg, Vec::new());
    }

    let (sha256, bytes) = match debbuild::sha256_file(&deb_path, LACT_MAX_DEB_BYTES) {
        Ok(pair) => pair,
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Failed to verify downloaded LACT .deb SHA-256: {err}"),
                Vec::new(),
            );
        }
    };
    if bytes == 0 {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            format!("Downloaded LACT package {} is empty.", asset.asset_name),
            Vec::new(),
        );
    }

    if let Err(err) = ensure_local_deb_mode_0644(&deb_path) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    on_progress(format!(
        "Installing SHA-256 verified LACT {} ({})...",
        asset.tag_name, asset.asset_name
    ));
    let deb_req = HelperRequest::InstallLocalDeb {
        deb_path,
        sha256,
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &deb_req, respect_gate)
}

/// Ensures a staged local `.deb` is a regular non-symlink file with mode `0644` (not group- or
/// world-writable under Debian's default `umask 0002`), matching `debian-update-helper`'s gate.
fn ensure_local_deb_mode_0644(deb_path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(deb_path)
        .map_err(|e| format!("Cannot inspect downloaded .deb {}: {e}", deb_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing non-regular or symlink .deb at {}",
            deb_path.display()
        ));
    }
    fs::set_permissions(deb_path, fs::Permissions::from_mode(0o644)).map_err(|e| {
        format!(
            "Cannot set mode 0644 on staged .deb {}: {e}",
            deb_path.display()
        )
    })
}

/// Inspects a local regular `.deb` file with `/usr/bin/dpkg-deb --field` and returns its
/// `(Package, Architecture)` control metadata. Refuses symlinks and non-regular files.
pub fn inspect_local_deb_package_and_arch(
    runner: &dyn CommandRunner,
    deb_path: &Path,
) -> Result<(String, String), String> {
    let meta = fs::symlink_metadata(deb_path)
        .map_err(|e| format!("Failed to stat {}: {e}", deb_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing non-regular or symlink .deb path {}",
            deb_path.display()
        ));
    }
    let path_str = deb_path
        .to_str()
        .ok_or_else(|| format!("Non-UTF-8 .deb path: {}", deb_path.display()))?;
    if path_str.is_empty()
        || path_str.starts_with('-')
        || path_str.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!("Invalid .deb path: {path_str:?}"));
    }

    let query_field = |field: &str| -> Result<String, String> {
        let cmd = Cmd::parsed(DPKG_DEB_BIN)
            .args(["--field", path_str, field])
            .timeout(DPKG_QUERY_TIMEOUT);
        let out = runner
            .run(&cmd)
            .map_err(|e| format!("Could not run dpkg-deb --field {field}: {e}"))?;
        if out.timed_out || !out.success() {
            let detail = out.stderr_text();
            return Err(if detail.trim().is_empty() {
                format!("dpkg-deb --field {field} failed (exit {:?}).", out.code)
            } else {
                format!("dpkg-deb --field {field} failed: {}", detail.trim())
            });
        }
        let val = out.stdout_text().trim().to_owned();
        if val.is_empty() {
            return Err(format!("Downloaded .deb is missing control field {field}."));
        }
        Ok(val)
    };

    let pkg = query_field("Package")?;
    let arch = query_field("Architecture")?;
    Ok((pkg, arch))
}

/// Unprivileged 1-click official native Epic Games Launcher `.deb` staging, `dpkg-deb` metadata
/// validation (`Package: epic-games-launcher`, `Architecture: amd64`), SHA-256 verification, and
/// `HelperRequest::InstallLocalDeb` install flow (no Flatpak sandbox).
pub fn install_curated_epic_games_sync(
    runner: &dyn CommandRunner,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    if respect_gate {
        let root = live_gate_root();
        if !is_helper_verb_open(HelperVerb::InstallLocalDeb, &root) {
            let msg = format!(
                "Epic Games Launcher 1-click install is ready, but privileged execution is currently in read-only mode ({}).",
                gate_closed_message(HelperVerb::InstallLocalDeb)
            );
            return HelperRunOutcome {
                verb: HelperVerb::InstallLocalDeb,
                exit: HelperExitKind::GateClosed(msg.clone()),
                events: Vec::new(),
                stderr: msg,
            };
        }
    }

    if let Err(err) = cachyos_mirror::validate_https_url(EPIC_GAMES_DEB_URL) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    on_progress("Downloading official Epic Games Launcher native .deb...".to_owned());
    let deb_path = staging_dir.join("epic-games-launcher.deb");
    let dl_cmd = match cachyos_mirror::curl_fetch_to_file_cmd(
        EPIC_GAMES_DEB_URL,
        &deb_path,
        EPIC_GAMES_MAX_DEB_BYTES,
        EPIC_GAMES_DOWNLOAD_TIMEOUT,
    ) {
        Ok(c) => c,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };
    let dl_out = match runner.run(&dl_cmd) {
        Ok(o) => o,
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Could not start Epic Games Launcher .deb download: {err}"),
                Vec::new(),
            );
        }
    };
    if dl_out.timed_out || !dl_out.success() {
        let detail = dl_out.stderr_text();
        let msg = if detail.trim().is_empty() {
            format!(
                "Failed to download Epic Games Launcher .deb (exit {:?}).",
                dl_out.code
            )
        } else {
            format!(
                "Failed to download Epic Games Launcher .deb: {}",
                detail.trim()
            )
        };
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, msg, Vec::new());
    }

    on_progress("Verifying Epic Games Launcher .deb metadata and SHA-256...".to_owned());
    let (pkg, arch) = match inspect_local_deb_package_and_arch(runner, &deb_path) {
        Ok(pair) => pair,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };
    if pkg != "epic-games-launcher" || arch != "amd64" {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            format!(
                "Unexpected Epic Games Launcher .deb metadata: expected Package=epic-games-launcher and Architecture=amd64, got Package={pkg:?} Architecture={arch:?}."
            ),
            Vec::new(),
        );
    }

    let (sha256, bytes) = match debbuild::sha256_file(&deb_path, EPIC_GAMES_MAX_DEB_BYTES) {
        Ok(pair) => pair,
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Failed to verify downloaded Epic Games Launcher .deb SHA-256: {err}"),
                Vec::new(),
            );
        }
    };
    if bytes == 0 {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            "Downloaded Epic Games Launcher .deb is empty.".to_owned(),
            Vec::new(),
        );
    }

    if let Err(err) = ensure_local_deb_mode_0644(&deb_path) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    on_progress(
        "Installing SHA-256 verified Epic Games Launcher (epic-games-launcher)...".to_owned(),
    );
    let deb_req = HelperRequest::InstallLocalDeb {
        deb_path,
        sha256,
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &deb_req, respect_gate)
}

/// Extracts the upstream base version before the trailing Arch `-pkgrel` suffix
/// (e.g. `"0.8.4-1.1"` -> `"0.8.4"`).
pub fn arch_upstream_base_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.rsplit_once('-').map_or(trimmed, |(base, _)| base)
}

/// Converts a CachyOS `mangohud` Arch version string (e.g. `"0.8.4-1.1"`) into a Debian version
/// (`"0.8.4+dfsg.cachyos1.1-1"`) that sorts strictly newer than Debian's `0.8.4+dfsg-1+b2` while
/// remaining strictly older than the next upstream release (`0.8.5-1`) without requiring an epoch.
pub fn format_cachyos_mangohud_deb_version(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err(format!("Invalid upstream MangoHud version: {raw:?}"));
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let mut cleaned = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '-' | '~' | ':') {
            cleaned.push(ch);
        } else if ch == '_' {
            cleaned.push('.');
        } else {
            return Err(format!(
                "Upstream MangoHud version {raw:?} contains unsupported character {ch:?}"
            ));
        }
    }
    if cleaned.is_empty() || !cleaned.as_bytes()[0].is_ascii_digit() {
        return Err(format!(
            "Sanitized MangoHud version {cleaned:?} must start with an ASCII digit."
        ));
    }

    let (base, pkgrel) = match cleaned.rsplit_once('-') {
        Some((b, r)) if !b.is_empty() && !r.is_empty() => (b, r),
        _ => (cleaned.as_str(), "1"),
    };
    if pkgrel.contains(':') || pkgrel.contains('-') {
        return Err(format!(
            "Invalid MangoHud pkgrel {pkgrel:?} in version {raw:?}"
        ));
    }
    Ok(format!("{base}+dfsg.cachyos{pkgrel}-1"))
}

/// Read-only check for whether `i386` multiarch is enabled via
/// `/usr/bin/dpkg --print-foreign-architectures`.
pub fn detect_i386_foreign_arch(runner: &dyn CommandRunner) -> bool {
    let cmd = Cmd::parsed(DPKG_BIN)
        .args(["--print-foreign-architectures"])
        .timeout(DPKG_QUERY_TIMEOUT);
    match runner.run(&cmd) {
        Ok(out) if !out.timed_out && out.success() => {
            out.stdout_text().lines().any(|line| line.trim() == "i386")
        }
        _ => false,
    }
}

fn fetch_and_extract_multilib_lib32_mangohud(
    runner: &dyn CommandRunner,
    expected_upstream_base: &str,
    staging_dir: &Path,
) -> Result<PathBuf, String> {
    let db_dir = staging_dir.join("repo-dbs");
    let dl_dir = staging_dir.join("downloads-32");
    let ext_dir = staging_dir.join("extracted-32");
    ensure_private_dir_no_symlink(&db_dir, true)?;
    ensure_private_dir_no_symlink(&dl_dir, true)?;
    ensure_private_dir_no_symlink(&ext_dir, true)?;

    let preferred_multilib = crate::config::load_preferred_arch_multilib_mirrors();
    let db_path = db_dir.join("multilib.db");
    let (winning_mirror, entries) = cachyos_mirror::fetch_arch_multilib_db_with_failover(
        runner,
        &preferred_multilib,
        &db_path,
    )?;
    let entry = entries
        .into_iter()
        .find(|e| e.name == "lib32-mangohud")
        .ok_or_else(|| {
            "Package \"lib32-mangohud\" was not found in Arch multilib.db.".to_owned()
        })?;

    let lib32_base = arch_upstream_base_version(&entry.version);
    if lib32_base != expected_upstream_base {
        return Err(format!(
            "Version mismatch between CachyOS mangohud ({expected_upstream_base}) and Arch multilib lib32-mangohud ({}).",
            entry.version
        ));
    }

    let filename = entry.filename.trim();
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.starts_with('-')
        || filename.bytes().any(|b| b < 0x20 || b == 0x7f)
        || !(filename.ends_with(".pkg.tar.zst") || filename.ends_with(".pkg.tar.xz"))
    {
        return Err(format!(
            "Invalid lib32-mangohud archive filename in multilib.db: {filename:?}"
        ));
    }

    let expected_sha = normalize_sha256_hex(&entry.sha256sum)?;
    let mut pkg_mirrors = vec![winning_mirror];
    pkg_mirrors.extend(preferred_multilib);
    let pkg_path = dl_dir.join(filename);
    cachyos_mirror::download_arch_multilib_package_with_failover(
        runner,
        filename,
        &expected_sha,
        &pkg_mirrors,
        &pkg_path,
    )?;

    cachyos_mirror::extract_arch_package_safely(runner, &pkg_path, &ext_dir, false)?;
    Ok(ext_dir)
}

fn collect_so_files_sorted(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read {}: {e}", dir.display()))?
        .filter_map(|res| res.ok().map(|e| e.path()))
        .collect();
    paths.sort();

    let mut out = Vec::new();
    for path in paths {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".so") || name.contains(".so.") {
            out.push((name.to_owned(), path));
        }
    }
    Ok(out)
}

/// Repackages verified CachyOS 64-bit `mangohud` and optional 32-bit `lib32-mangohud` trees into a
/// single Debian multiarch-compatible `mangohud_<ver>_amd64.deb` with `/usr/lib/x86_64-linux-gnu/mangohud`
/// and `/usr/lib/i386-linux-gnu/mangohud` paths plus rewritten Vulkan implicit layer manifests.
pub fn build_cachyos_mangohud_deb(
    runner: &dyn CommandRunner,
    extracted_64_root: &Path,
    extracted_32_root: Option<&Path>,
    upstream_version: &str,
    include_i386_depends: bool,
    out_dir: &Path,
) -> Result<BuiltDeb, String> {
    let deb_ver = format_cachyos_mangohud_deb_version(upstream_version)?;
    let mut spec = DebPackageSpec::new(
        PackageName::parse("mangohud").map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::amd64(),
        "debian-update local repackager <root@localhost>",
        "Vulkan and OpenGL performance overlay repackaged from CachyOS (64-bit + 32-bit)",
    )
    .map_err(|e| e.to_string())?;
    spec.section = "games".to_owned();
    spec.priority = "optional".to_owned();
    spec.replaces = Some("mangohud, mangohud:i386".to_owned());
    spec.conflicts = Some("mangohud:i386".to_owned());
    spec.depends = Some(if include_i386_depends {
        format!("{MANGOHUD_DEPENDS_AMD64}, {MANGOHUD_DEPENDS_I386}")
    } else {
        MANGOHUD_DEPENDS_AMD64.to_owned()
    });
    spec.description_long = vec![
        "Locally repackaged CachyOS MangoHud 64-bit and 32-bit overlay libraries remapped to Debian multiarch paths."
            .to_owned(),
        "Verified via CachyOS mirror SHA-256 + pinned OpenPGP signature and Arch multilib SHA-256 before packaging."
            .to_owned(),
    ];

    // 1. 64-bit binaries: /usr/bin/{mangohud,mangoapp,mangohudctl,mangoplot} (0755).
    let mut has_mangohud_bin = false;
    let usr_bin = extracted_64_root.join("usr/bin");
    for &bin_name in MANGOHUD_BIN_NAMES {
        let path = usr_bin.join(bin_name);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let bytes =
            fs::read(&path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        if bytes.is_empty() {
            continue;
        }
        spec.add_file(format!("/usr/bin/{bin_name}"), bytes, 0o755)
            .map_err(|e| e.to_string())?;
        if bin_name == "mangohud" {
            has_mangohud_bin = true;
        }
    }
    if !has_mangohud_bin {
        return Err("Extracted CachyOS mangohud archive is missing /usr/bin/mangohud.".to_owned());
    }

    // 2. 64-bit shared libraries: usr/lib/mangohud/*.so -> /usr/lib/x86_64-linux-gnu/mangohud/*.so (0755).
    let libs_64 = collect_so_files_sorted(&extracted_64_root.join("usr/lib/mangohud"))?;
    if libs_64.is_empty() {
        return Err(
            "Extracted CachyOS mangohud archive contained no usr/lib/mangohud/*.so libraries."
                .to_owned(),
        );
    }
    for (name, path) in libs_64 {
        let bytes =
            fs::read(&path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        spec.add_file(
            format!("/usr/lib/x86_64-linux-gnu/mangohud/{name}"),
            bytes,
            0o755,
        )
        .map_err(|e| e.to_string())?;
    }

    // 3. 64-bit Vulkan implicit layer manifest (rewrite /usr/lib/mangohud/ -> /usr/lib/x86_64-linux-gnu/mangohud/).
    let vk_64_path =
        extracted_64_root.join("usr/share/vulkan/implicit_layer.d/MangoHud.x86_64.json");
    let vk_64_meta = fs::symlink_metadata(&vk_64_path).map_err(|_| {
        "Extracted CachyOS mangohud archive is missing usr/share/vulkan/implicit_layer.d/MangoHud.x86_64.json."
            .to_owned()
    })?;
    if vk_64_meta.file_type().is_symlink() || !vk_64_meta.is_file() {
        return Err("Refusing non-regular MangoHud.x86_64.json manifest.".to_owned());
    }
    let vk_64_raw = fs::read_to_string(&vk_64_path)
        .map_err(|e| format!("Failed to read {}: {e}", vk_64_path.display()))?;
    let vk_64_rewritten =
        vk_64_raw.replace("/usr/lib/mangohud/", "/usr/lib/x86_64-linux-gnu/mangohud/");
    spec.add_file(
        "/usr/share/vulkan/implicit_layer.d/MangoHud.x86_64.json",
        vk_64_rewritten.into_bytes(),
        0o644,
    )
    .map_err(|e| e.to_string())?;

    // 4. Optional 32-bit shared libraries and Vulkan manifest (usr/lib32/mangohud -> /usr/lib/i386-linux-gnu/mangohud).
    if let Some(root_32) = extracted_32_root {
        let libs_32 = collect_so_files_sorted(&root_32.join("usr/lib32/mangohud"))?;
        if libs_32.is_empty() {
            return Err(
                "Extracted lib32-mangohud archive contained no usr/lib32/mangohud/*.so libraries."
                    .to_owned(),
            );
        }
        for (name, path) in libs_32 {
            let bytes =
                fs::read(&path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            spec.add_file(
                format!("/usr/lib/i386-linux-gnu/mangohud/{name}"),
                bytes,
                0o755,
            )
            .map_err(|e| e.to_string())?;
        }

        let vk_32_path = root_32.join("usr/share/vulkan/implicit_layer.d/MangoHud.x86.json");
        let vk_32_meta = fs::symlink_metadata(&vk_32_path).map_err(|_| {
            "Extracted lib32-mangohud archive is missing usr/share/vulkan/implicit_layer.d/MangoHud.x86.json."
                .to_owned()
        })?;
        if vk_32_meta.file_type().is_symlink() || !vk_32_meta.is_file() {
            return Err("Refusing non-regular MangoHud.x86.json manifest.".to_owned());
        }
        let vk_32_raw = fs::read_to_string(&vk_32_path)
            .map_err(|e| format!("Failed to read {}: {e}", vk_32_path.display()))?;
        let vk_32_rewritten =
            vk_32_raw.replace("/usr/lib32/mangohud/", "/usr/lib/i386-linux-gnu/mangohud/");
        spec.add_file(
            "/usr/share/vulkan/implicit_layer.d/MangoHud.x86.json",
            vk_32_rewritten.into_bytes(),
            0o644,
        )
        .map_err(|e| e.to_string())?;
    }

    // 5. Docs, icons, manpages, metainfo, and licenses (0644).
    for rel_tree in [
        "usr/share/doc/mangohud",
        "usr/share/icons",
        "usr/share/man",
        "usr/share/metainfo",
        "usr/share/licenses/mangohud",
    ] {
        let tree_dir = extracted_64_root.join(rel_tree);
        if !tree_dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_regular_files_sorted(&tree_dir, &tree_dir, &mut files)?;
        for (rel, full_path) in files {
            let Some(rel_str) = rel.to_str() else {
                return Err(format!(
                    "Non-UTF-8 path under /{rel_tree}: {}",
                    rel.display()
                ));
            };
            let bytes = fs::read(&full_path)
                .map_err(|e| format!("Failed to read {}: {e}", full_path.display()))?;
            spec.add_file(format!("/{rel_tree}/{rel_str}"), bytes, 0o644)
                .map_err(|e| e.to_string())?;
        }
    }

    ensure_private_dir_no_symlink(out_dir, true)?;
    let safe_file_ver = deb_ver.replace(':', ".");
    let deb_path = out_dir.join(format!("mangohud_{safe_file_ver}_amd64.deb"));
    spec.write_deb(runner, &deb_path, TarCompression::Zstd)
        .map_err(|e| format!("Failed to build CachyOS mangohud .deb: {e}"))
}

fn is_safe_tar_member_path(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    !Path::new(trimmed).components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    })
}

fn select_github_tarball_asset(
    release_json: &str,
    patterns: &[&str],
    allowed_hosts: &[&str],
) -> Result<(String, String, String), String> {
    if release_json.len() > LACT_MAX_JSON_BYTES {
        return Err(format!(
            "GitHub release payload exceeds {LACT_MAX_JSON_BYTES} bytes."
        ));
    }
    let root: serde_json::Value = serde_json::from_str(release_json)
        .map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
    let tag_name = root
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
        .ok_or_else(|| "GitHub release JSON is missing a valid tag_name.".to_owned())?
        .to_owned();
    let assets = root
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "GitHub release JSON is missing an assets array.".to_owned())?;

    for asset in assets {
        let Some(name) = asset.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        let Some(url) = asset
            .get("browser_download_url")
            .and_then(|v| v.as_str())
            .map(str::trim)
        else {
            continue;
        };
        if name.is_empty()
            || name.starts_with('-')
            || name.starts_with('.')
            || name.len() > 200
            || name.contains('/')
            || name.contains('\\')
            || name.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if [
            "arm64", "aarch64", "armv7", "armhf", "i386", "i686", "sha256", ".asc", ".sig",
        ]
        .iter()
        .any(|bad| lower.contains(bad))
        {
            continue;
        }
        if !patterns.iter().all(|pat| name.contains(pat)) {
            continue;
        }
        if validate_https_url_with_hosts(url, allowed_hosts).is_err() {
            continue;
        }
        return Ok((tag_name, name.to_owned(), url.to_owned()));
    }

    Err(format!(
        "No matching release tarball asset found for tag {tag_name}."
    ))
}

fn select_github_deb_asset(
    release_json: &str,
    patterns: &[&str],
    allowed_hosts: &[&str],
) -> Result<LactReleaseAsset, String> {
    if release_json.len() > LACT_MAX_JSON_BYTES {
        return Err(format!(
            "GitHub release payload exceeds {LACT_MAX_JSON_BYTES} bytes."
        ));
    }
    let root: serde_json::Value = serde_json::from_str(release_json)
        .map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
    let tag_name = root
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
        .ok_or_else(|| "GitHub release JSON is missing a valid tag_name.".to_owned())?
        .to_owned();
    let assets = root
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "GitHub release JSON is missing an assets array.".to_owned())?;

    for asset in assets {
        let Some(name) = asset.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        let Some(url) = asset
            .get("browser_download_url")
            .and_then(|v| v.as_str())
            .map(str::trim)
        else {
            continue;
        };
        if !is_safe_deb_asset_filename(name) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if [
            "arm64", "aarch64", "armv7", "armhf", "i386", "i686", "ppc64", "riscv64", "s390x",
            "dbgsym",
        ]
        .iter()
        .any(|bad| lower.contains(bad))
        {
            continue;
        }
        if !patterns.iter().all(|pat| name.contains(pat)) {
            continue;
        }
        if validate_https_url_with_hosts(url, allowed_hosts).is_err() {
            continue;
        }
        return Ok(LactReleaseAsset {
            tag_name,
            asset_name: name.to_owned(),
            download_url: url.to_owned(),
        });
    }

    Err(format!(
        "No compatible amd64/all .deb asset found in GitHub release {tag_name}."
    ))
}

fn fetch_github_release_json(
    runner: &dyn CommandRunner,
    api_url: &str,
    allowed_hosts: &[&str],
) -> Result<String, String> {
    validate_https_url_with_hosts(api_url, allowed_hosts)?;
    let cmd = Cmd::parsed(CURL_BIN)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            &LACT_MAX_JSON_BYTES.to_string(),
            "--connect-timeout",
            "15",
            "--max-time",
            &LACT_API_TIMEOUT.as_secs().to_string(),
            "--header",
            "Accept: application/vnd.github+json",
            "--header",
            "User-Agent: debian-update",
            "--",
            api_url,
        ])
        .timeout(LACT_API_TIMEOUT.saturating_add(Duration::from_secs(10)));
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("Could not query GitHub releases ({api_url}): {e}"))?;
    if out.timed_out || !out.success() {
        let detail = out.stderr_text();
        return Err(if detail.trim().is_empty() {
            format!("Failed to query GitHub releases (exit {:?}).", out.code)
        } else {
            format!("Failed to query GitHub releases: {}", detail.trim())
        });
    }
    Ok(out.stdout_text())
}

fn safe_extract_tarball(
    runner: &dyn CommandRunner,
    archive_path: &Path,
    dest_dir: &Path,
) -> Result<(), String> {
    let archive_str = archive_path
        .to_str()
        .ok_or_else(|| "Non-UTF-8 tarball path.".to_owned())?;
    let dest_str = dest_dir
        .to_str()
        .ok_or_else(|| "Non-UTF-8 extract directory path.".to_owned())?;

    let list_cmd = Cmd::parsed(TAR_BIN)
        .args(["-tf", archive_str])
        .timeout(Duration::from_secs(60));
    let list_out = runner
        .run(&list_cmd)
        .map_err(|e| format!("Could not inspect tarball entries: {e}"))?;
    if list_out.timed_out || !list_out.success() {
        return Err(format!(
            "Failed to list tarball contents: {}",
            list_out.stderr_text().trim()
        ));
    }
    for line in list_out.stdout_text().lines() {
        if !is_safe_tar_member_path(line) {
            return Err(format!(
                "Refusing tarball containing unsafe member path {line:?}."
            ));
        }
    }

    ensure_private_dir_no_symlink(dest_dir, true)?;
    let extract_cmd = Cmd::parsed(TAR_BIN)
        .args([
            "-xf",
            archive_str,
            "-C",
            dest_str,
            "--no-same-owner",
            "--no-same-permissions",
        ])
        .timeout(Duration::from_secs(120));
    let ext_out = runner
        .run(&extract_cmd)
        .map_err(|e| format!("Could not extract tarball: {e}"))?;
    if ext_out.timed_out || !ext_out.success() {
        return Err(format!(
            "Failed to extract tarball: {}",
            ext_out.stderr_text().trim()
        ));
    }
    Ok(())
}

fn inspect_tree_elf64_max_glibc(root_dir: &Path) -> Result<Option<GlibcVersion>, String> {
    let mut files = Vec::new();
    collect_regular_files_sorted(root_dir, root_dir, &mut files)?;
    let mut max_glibc: Option<GlibcVersion> = None;
    for (_, path) in files {
        let bytes =
            fs::read(&path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        if bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF" && bytes[4] == 2 && bytes[5] == 1 {
            let abi = cachyos::parse_elf64_abi_requirements(&bytes)?;
            if let Some(req) = distro::max_glibc_from_tags(&abi.version_needs) {
                max_glibc = Some(max_glibc.map_or(req, |cur| cur.max(req)));
            }
        }
    }
    Ok(max_glibc)
}

fn stage_mangohud_github_opt_deb(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    staging_dir: &Path,
    on_progress: &mut dyn FnMut(String),
) -> Result<(PathBuf, String, String), String> {
    let spec = curated_apps::MANGOHUD_OPT_BUNDLE_SPEC;
    on_progress(format!(
        "Checking latest upstream {} release on GitHub...",
        spec.github_repo
    ));
    let json = fetch_github_release_json(runner, spec.releases_api_url, LACT_ALLOWED_HOSTS)?;
    let (tag_name, asset_name, dl_url) =
        select_github_tarball_asset(&json, &["MangoHud-", ".tar.gz"], LACT_ALLOWED_HOSTS)?;

    let clean_ver = normalize_curated_version(&tag_name)
        .ok_or_else(|| format!("Invalid MangoHud GitHub release tag {tag_name:?}."))?;
    let deb_ver = format!("{clean_ver}-1~norse1");

    on_progress(format!("Downloading {asset_name} ({tag_name})..."));
    let tarball_path = staging_dir.join(&asset_name);
    let dl_cmd = cachyos_mirror::curl_fetch_to_file_cmd(
        &dl_url,
        &tarball_path,
        64 * 1024 * 1024,
        LACT_DOWNLOAD_TIMEOUT,
    )?;
    let dl_out = runner
        .run(&dl_cmd)
        .map_err(|e| format!("Could not start MangoHud tarball download: {e}"))?;
    if dl_out.timed_out || !dl_out.success() {
        return Err(format!(
            "Failed to download MangoHud tarball {}: {}",
            asset_name,
            dl_out.stderr_text().trim()
        ));
    }

    let extract_dir = staging_dir.join("mangohud-gh-extracted");
    safe_extract_tarball(runner, &tarball_path, &extract_dir)?;

    let mut all_files = Vec::new();
    collect_regular_files_sorted(&extract_dir, &extract_dir, &mut all_files)?;
    if all_files.is_empty() {
        return Err("Extracted MangoHud GitHub archive contained no regular files.".to_owned());
    }

    let mut max_glibc: Option<GlibcVersion> = None;
    let mut binaries: Vec<BundleFile> = Vec::new();
    let mut private_libs: Vec<BundleFile> = Vec::new();
    let mut seen_paths = BTreeSet::new();

    for (rel, full_path) in all_files {
        let rel_str = rel.to_string_lossy();
        let bytes = fs::read(&full_path)
            .map_err(|e| format!("Failed to read {}: {e}", full_path.display()))?;
        let is_elf = bytes.len() >= 6 && &bytes[0..4] == b"\x7fELF";
        let is_elf32 = is_elf && bytes[4] == 1;
        let is_elf64 = is_elf && bytes[4] == 2 && bytes[5] == 1;
        if is_elf32 {
            // private_bundle inspects ELF64 dynamic headers; skip 32-bit sidecars in /opt bundle.
            continue;
        }
        if is_elf64 {
            let abi = cachyos::parse_elf64_abi_requirements(&bytes)?;
            if let Some(req) = distro::max_glibc_from_tags(&abi.version_needs) {
                max_glibc = Some(max_glibc.map_or(req, |cur| cur.max(req)));
            }
        }

        let Some(fname) = full_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower_rel = rel_str.to_ascii_lowercase();
        if lower_rel.contains("lib32") || lower_rel.contains("i386") {
            continue;
        }

        if (lower_rel.contains("/bin/") || lower_rel.starts_with("bin/"))
            && MANGOHUD_BIN_NAMES.contains(&fname)
        {
            let install_path = format!("{}/bin/{fname}", spec.opt_prefix);
            if seen_paths.insert(install_path.clone()) {
                let contents = if fname == "mangohud" && !is_elf {
                    let text = String::from_utf8_lossy(&bytes);
                    text.replace("/usr/$LIB/mangohud", &format!("{}/lib", spec.opt_prefix))
                        .replace("/usr/\\$LIB/mangohud", &format!("{}/lib", spec.opt_prefix))
                        .replace("/usr/lib/mangohud", &format!("{}/lib", spec.opt_prefix))
                        .into_bytes()
                } else {
                    bytes
                };
                binaries.push(BundleFile {
                    install_path,
                    contents,
                    mode: 0o755,
                });
            }
        } else if fname.contains(".so") && !private_bundle::is_base_system_abi_lib(fname) {
            let install_path = format!("{}/lib/{fname}", spec.opt_prefix);
            if seen_paths.insert(install_path.clone()) {
                private_libs.push(BundleFile {
                    install_path,
                    contents: bytes,
                    mode: 0o644,
                });
            }
        } else if lower_rel.contains("implicit_layer.d") && fname.ends_with(".json") {
            let install_path = format!("{}/share/vulkan/implicit_layer.d/{fname}", spec.opt_prefix);
            if seen_paths.insert(install_path.clone()) {
                let rewritten = String::from_utf8_lossy(&bytes)
                    .replace(
                        "/usr/lib/mangohud/libMangoHud.so",
                        &format!("{}/lib/libMangoHud.so", spec.opt_prefix),
                    )
                    .replace(
                        "/usr/$LIB/mangohud/libMangoHud.so",
                        &format!("{}/lib/libMangoHud.so", spec.opt_prefix),
                    )
                    .into_bytes();
                binaries.push(BundleFile {
                    install_path,
                    contents: rewritten,
                    mode: 0o644,
                });
            }
        }
    }

    if !binaries
        .iter()
        .any(|b| b.install_path == format!("{}/bin/mangohud", spec.opt_prefix))
    {
        return Err("Extracted MangoHud GitHub archive is missing bin/mangohud.".to_owned());
    }

    if !curated_apps::mangohud_opt_bundle_compatible_with_host(profile, max_glibc) {
        return Err(format!(
            "MangoHud GitHub release ({tag_name}) requires {} which is incompatible with {} ({}) glibc ABI.",
            max_glibc
                .map(|g| format!("GLIBC_{g}"))
                .unwrap_or_else(|| "unknown GLIBC".to_owned()),
            profile.kind.display_name(),
            profile.base.slug()
        ));
    }

    let bundle_spec = curated_apps::mangohud_private_bundle_spec(
        profile,
        &deb_ver,
        "amd64",
        max_glibc,
        binaries,
        private_libs,
    )
    .map_err(|e| e.to_string())?;
    let deb_bytes = private_bundle::stage_private_bundle_deb(&bundle_spec, &FootprintIndex::new())
        .map_err(|e| e.to_string())?;

    let out_dir = staging_dir.join("debs");
    ensure_private_dir_no_symlink(&out_dir, true)?;
    let deb_path = out_dir.join(format!("{}_{deb_ver}_amd64.deb", spec.bundle_pkg_name));
    fs::write(&deb_path, &deb_bytes)
        .map_err(|e| format!("Failed to write {}: {e}", deb_path.display()))?;
    ensure_local_deb_mode_0644(&deb_path)?;
    let sha256 = debbuild::sha256_bytes(&deb_bytes);
    Ok((deb_path, sha256, tag_name))
}

fn install_mangohud_native_apt_sync(
    runner: &dyn CommandRunner,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
    fallback_note: Option<&str>,
) -> HelperRunOutcome {
    if !apt_package_available(runner, "mangohud") {
        let base_msg = "Native APT package 'mangohud' was not found in configured repositories.";
        let msg = match fallback_note {
            Some(note) => format!("{note} {base_msg}"),
            None => base_msg.to_owned(),
        };
        return failed_helper_outcome(HelperVerb::Install, msg, Vec::new());
    }
    let mut packages = vec!["mangohud".to_owned()];
    if detect_i386_foreign_arch(runner) && apt_package_available(runner, "mangohud:i386") {
        packages.push("mangohud:i386".to_owned());
    }
    if let Some(note) = fallback_note {
        on_progress(format!(
            "{note} Falling back to native APT ({})...",
            packages.join(", ")
        ));
    } else {
        on_progress(format!(
            "Installing native APT MangoHud ({})...",
            packages.join(", ")
        ));
    }
    let req = HelperRequest::Install {
        packages,
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &req, respect_gate)
}

/// Unprivileged 1-click MangoHud install flow for the detected host distribution via
/// [`install_curated_mangohud_for_distro_sync`].
pub fn install_curated_mangohud_sync(
    runner: &dyn CommandRunner,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let profile = DistroProfile::detect(&SysRoot::real());
    install_curated_mangohud_for_distro_sync(
        runner,
        &profile,
        cpu_level,
        keyring_path,
        staging_dir,
        respect_gate,
        on_progress,
    )
}

/// Distro-aware MangoHud 1-click install flow (PPA-free, ABI-safe):
/// * **Pure Debian Sid:** GPG-verified CachyOS/multilib repack path.
/// * **Bookworm / LMDE 6 / Devuan 5 / Ubuntu 22.04:** strictly native APT multiarch (`mangohud` + `mangohud:i386`).
/// * **Debian 13 / Testing / MX 25 / LMDE 7 / Devuan 6 / Ubuntu 24.04-26.10 / Mint / Pop!_OS:**
///   fetches upstream `flightlessmango/MangoHud` GitHub tarball, verifies 64-bit ELF `GLIBC_*`
///   compatibility against host `libc.so.6`, packages `/opt/norse-apps/mangohud` into
///   `norse-app-mangohud_<ver>-1~norse1_amd64.deb`, and falls back cleanly to native APT on error
///   or glibc incompatibility.
pub fn install_curated_mangohud_for_distro_sync(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let policy = curated_apps::resolve_mangohud_policy(profile);
    if let debian_update_core::shield::ShieldVerdict::HardBlock { reason, .. } = &policy.verdict {
        return failed_helper_outcome(HelperVerb::Install, reason.clone(), Vec::new());
    }

    if !curated_apps::mangohud_arch_repack_permitted(profile) {
        if policy.delivery_method == DeliveryMethod::NativeArchiveOnly {
            return install_mangohud_native_apt_sync(runner, respect_gate, on_progress, None);
        }

        if respect_gate {
            let root = live_gate_root();
            if !is_helper_verb_open(HelperVerb::InstallLocalDeb, &root) {
                let msg = format!(
                    "MangoHud 1-click install is ready, but privileged execution is currently in read-only mode ({}).",
                    gate_closed_message(HelperVerb::InstallLocalDeb)
                );
                return HelperRunOutcome {
                    verb: HelperVerb::InstallLocalDeb,
                    exit: HelperExitKind::GateClosed(msg.clone()),
                    events: Vec::new(),
                    stderr: msg,
                };
            }
        }

        match stage_mangohud_github_opt_deb(runner, profile, staging_dir, on_progress) {
            Ok((deb_path, sha256, tag_name)) => {
                on_progress(format!(
                    "Installing SHA-256 verified norse-app-mangohud ({tag_name})..."
                ));
                let deb_req = HelperRequest::InstallLocalDeb {
                    deb_path,
                    sha256,
                    allow_mixed_archives: false,
                };
                return run_helper_sync(runner, &deb_req, respect_gate);
            }
            Err(reason) => {
                return install_mangohud_native_apt_sync(
                    runner,
                    respect_gate,
                    on_progress,
                    Some(&reason),
                );
            }
        }
    }

    if respect_gate {
        let root = live_gate_root();
        if !is_helper_verb_open(HelperVerb::InstallLocalDeb, &root) {
            let msg = format!(
                "CachyOS MangoHud 1-click install is ready, but privileged execution is currently in read-only mode ({}).",
                gate_closed_message(HelperVerb::InstallLocalDeb)
            );
            return HelperRunOutcome {
                verb: HelperVerb::InstallLocalDeb,
                exit: HelperExitKind::GateClosed(msg.clone()),
                events: Vec::new(),
                stderr: msg,
            };
        }
    }

    on_progress("Fetching tier-locked CachyOS repository indexes for mangohud...".to_owned());
    let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
    let mut indexes = match fetch_all_nvidia_repo_indexes(
        runner,
        &preferred_mirrors,
        cpu_level,
        keyring_path,
        staging_dir,
    ) {
        Ok(i) => i,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };
    if let Err(err) = ensure_cachyos_baseline_repo_index(
        runner,
        &preferred_mirrors,
        cpu_level,
        keyring_path,
        staging_dir,
        &mut indexes,
    ) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    let pkg_64 = match find_cachyos_package_in_indexes(&indexes, "mangohud", cpu_level) {
        Ok(p) => p,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Downloading and GPG-verifying CachyOS {} ({})...",
        pkg_64.name, pkg_64.version
    ));
    let stage_64 = staging_dir.join("mangohud-64");
    if let Err(err) = ensure_private_dir_no_symlink(&stage_64, true) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }
    let extracted_64 = match download_verify_and_extract_cachyos_pkg(
        runner,
        &pkg_64,
        cpu_level,
        keyring_path,
        &stage_64,
    ) {
        Ok(dir) => dir,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    let upstream_base = arch_upstream_base_version(&pkg_64.version);
    on_progress(format!(
        "Downloading and SHA-256 verifying 32-bit lib32-mangohud ({upstream_base})..."
    ));
    let stage_32 = staging_dir.join("mangohud-32");
    if let Err(err) = ensure_private_dir_no_symlink(&stage_32, true) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }
    let extracted_32 =
        match fetch_and_extract_multilib_lib32_mangohud(runner, upstream_base, &stage_32) {
            Ok(dir) => dir,
            Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
        };

    let include_i386_depends = detect_i386_foreign_arch(runner);
    on_progress(format!(
        "Packaging CachyOS MangoHud {} (64-bit + 32-bit) into Debian multiarch .deb...",
        pkg_64.version
    ));
    let out_dir = staging_dir.join("debs");
    let built = match build_cachyos_mangohud_deb(
        runner,
        &extracted_64,
        Some(&extracted_32),
        &pkg_64.version,
        include_i386_depends,
        &out_dir,
    ) {
        Ok(b) => b,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Installing SHA-256 verified {}...",
        built
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mangohud.deb")
    ));
    let deb_req = HelperRequest::InstallLocalDeb {
        deb_path: built.path,
        sha256: built.sha256,
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &deb_req, respect_gate)
}

/// Converts an upstream Arch/CachyOS version string into a valid Debian package version with a
/// local `~norse1` suffix.
pub fn sanitize_arch_version_for_deb(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err(format!("Invalid upstream package version: {raw:?}"));
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let mut cleaned = String::with_capacity(stripped.len() + 10);
    for ch in stripped.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '+' | '-' | '~' | ':') {
            cleaned.push(ch);
        } else if ch == '_' {
            cleaned.push('.');
        } else {
            return Err(format!(
                "Upstream package version {raw:?} contains unsupported character {ch:?}"
            ));
        }
    }
    if cleaned.is_empty() || !cleaned.as_bytes()[0].is_ascii_digit() {
        return Err(format!(
            "Sanitized Debian version {cleaned:?} must start with an ASCII digit."
        ));
    }
    if cleaned.contains('-') {
        cleaned.push_str("~norse1");
    } else {
        cleaned.push_str("-1~norse1");
    }
    Ok(cleaned)
}

/// Read-only check for whether a package name (with optional `:arch` suffix such as `:i386`)
/// is present in the configured Debian APT cache via `/usr/bin/apt-cache show -- <pkg>`.
pub fn apt_package_available(runner: &dyn CommandRunner, pkg: &str) -> bool {
    let clean = pkg.trim();
    if clean.is_empty() || clean.starts_with('-') || clean.len() > 128 {
        return false;
    }
    let (base, arch_opt) = match clean.split_once(':') {
        Some((b, a)) => (b, Some(a)),
        None => (clean, None),
    };
    if base.len() < 2
        || !base.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.')
        })
    {
        return false;
    }
    if let Some(arch) = arch_opt
        && (arch.is_empty()
            || !arch
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
    {
        return false;
    }
    let cmd = Cmd::parsed(APT_CACHE_BIN)
        .args(["show", "--", clean])
        .timeout(APT_SEARCH_TIMEOUT);
    match runner.run(&cmd) {
        Ok(out) => !out.timed_out && out.success() && out.stdout_text().contains("Package:"),
        Err(_) => false,
    }
}

fn normalize_sha256_hex(raw: &str) -> Result<String, String> {
    let hex = raw.trim().to_ascii_lowercase();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("Invalid SHA-256 digest in mirror index: {raw:?}"));
    }
    Ok(hex)
}

fn find_cachyos_package_in_indexes(
    indexes: &[MirrorRepoIndex],
    pkg_name: &str,
    cpu_level: CpuLevel,
) -> Result<MirrorPackageRef, String> {
    for idx in indexes {
        if let Some(entry) = idx.entries.iter().find(|e| e.name == pkg_name) {
            return idx.package_ref(cpu_level, entry);
        }
    }
    Err(format!(
        "Package {pkg_name:?} was not found in any tier-compatible CachyOS repository index."
    ))
}

fn download_verify_and_extract_cachyos_pkg(
    runner: &dyn CommandRunner,
    pkg: &MirrorPackageRef,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
) -> Result<PathBuf, String> {
    cachyos_mirror::validate_https_url(&pkg.url)?;
    cachyos_mirror::validate_https_url(&pkg.sig_url)?;
    cachyos::assert_kernel_tier_lock(cpu_level, &pkg.url)?;
    cachyos::assert_kernel_tier_lock(cpu_level, &pkg.sig_url)?;
    let expected_sha = normalize_sha256_hex(&pkg.sha256)?;

    let dl_dir = staging_dir.join("downloads");
    let ext_dir = staging_dir.join("extracted");
    ensure_private_dir_no_symlink(&dl_dir, true)?;
    ensure_private_dir_no_symlink(&ext_dir, true)?;

    let pkg_path = dl_dir.join(&pkg.filename);
    let sig_path = dl_dir.join(format!("{}.sig", pkg.filename));
    let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();

    cachyos_mirror::download_cachyos_package_with_failover(
        runner,
        &pkg.url,
        &pkg.sig_url,
        &expected_sha,
        cpu_level,
        &preferred_mirrors,
        &pkg_path,
        &sig_path,
        &pkg.name,
    )?;

    let resolved_keyring =
        cachyos::resolve_or_materialize_cachyos_keyring(keyring_path, staging_dir)?;
    let signed = [SignedArtifact {
        keyring: resolved_keyring.as_path(),
        sig_path: sig_path.as_path(),
        payload_path: pkg_path.as_path(),
    }];
    cachyos_mirror::verify_cachyos_artifacts_with_self_heal(
        runner,
        &signed,
        &preferred_mirrors,
        staging_dir,
    )?;

    cachyos_mirror::extract_arch_package_safely(runner, &pkg_path, &ext_dir, false)?;
    Ok(ext_dir)
}

fn collect_regular_files_sorted(
    base: &Path,
    dir: &Path,
    out: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory {}: {e}", dir.display()))?;
    let mut children = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("Failed to iterate directory {}: {e}", dir.display()))?;
        children.push(entry.path());
    }
    children.sort();
    for path in children {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_regular_files_sorted(base, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|e| {
                    format!(
                        "Failed to compute relative path for {}: {e}",
                        path.display()
                    )
                })?
                .to_path_buf();
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Repackages an extracted CachyOS `scx-scheds` tree into a local `scx-scheds-norse_<ver>_amd64.deb`
/// containing `/usr/bin/scx_*` binaries (`0755`), systemd units (`0644`), and optional
/// `/etc/default/*` configs (`0644`), all with `root:root` ownership.
pub fn build_scx_scheds_deb(
    runner: &dyn CommandRunner,
    extracted_root: &Path,
    upstream_version: &str,
    out_dir: &Path,
) -> Result<BuiltDeb, String> {
    let deb_ver = sanitize_arch_version_for_deb(upstream_version)?;
    let mut spec = DebPackageSpec::new(
        PackageName::parse(SCX_SCHEDS_NORSE_DEB_NAME).map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::amd64(),
        "debian-update local repackager <root@localhost>",
        "sched_ext (scx) BPF CPU schedulers repackaged from verified CachyOS archive",
    )
    .map_err(|e| e.to_string())?;
    spec.section = "admin".to_owned();
    spec.priority = "optional".to_owned();
    spec.description_long = vec![
        "Locally repackaged scx_ext BPF CPU scheduler binaries and systemd service units."
            .to_owned(),
        "Verified via CachyOS mirror SHA-256 digest and pinned OpenPGP signature before packaging."
            .to_owned(),
    ];

    let mut bin_count = 0usize;
    let usr_bin = extracted_root.join("usr/bin");
    if usr_bin.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&usr_bin)
            .map_err(|e| format!("Failed to read {}: {e}", usr_bin.display()))?
            .filter_map(|res| res.ok().map(|e| e.path()))
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("scx_") {
                continue;
            }
            let bytes =
                fs::read(&path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            if bytes.is_empty() {
                continue;
            }
            spec.add_file(format!("/usr/bin/{name}"), bytes, 0o755)
                .map_err(|e| e.to_string())?;
            bin_count += 1;
        }
    }

    if bin_count == 0 {
        return Err(
            "Extracted scx-scheds archive contained no /usr/bin/scx_* binaries.".to_owned(),
        );
    }

    for unit_dir_rel in ["usr/lib/systemd/system", "lib/systemd/system"] {
        let unit_dir = extracted_root.join(unit_dir_rel);
        if !unit_dir.is_dir() {
            continue;
        }
        let mut units: Vec<PathBuf> = fs::read_dir(&unit_dir)
            .map_err(|e| format!("Failed to read {}: {e}", unit_dir.display()))?
            .filter_map(|res| res.ok().map(|e| e.path()))
            .collect();
        units.sort();
        for path in units {
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !(name.ends_with(".service")
                || name.ends_with(".timer")
                || name.ends_with(".target"))
            {
                continue;
            }
            let bytes =
                fs::read(&path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            spec.add_file(format!("/usr/lib/systemd/system/{name}"), bytes, 0o644)
                .map_err(|e| e.to_string())?;
        }
    }

    let etc_default = extracted_root.join("etc/default");
    if etc_default.is_dir() {
        let mut defaults: Vec<PathBuf> = fs::read_dir(&etc_default)
            .map_err(|e| format!("Failed to read {}: {e}", etc_default.display()))?
            .filter_map(|res| res.ok().map(|e| e.path()))
            .collect();
        defaults.sort();
        for path in defaults {
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let bytes =
                fs::read(&path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
            spec.add_file(format!("/etc/default/{name}"), bytes, 0o644)
                .map_err(|e| e.to_string())?;
        }
    }

    ensure_private_dir_no_symlink(out_dir, true)?;
    let safe_file_ver = deb_ver.replace(':', ".");
    let deb_path = out_dir.join(format!(
        "{SCX_SCHEDS_NORSE_DEB_NAME}_{safe_file_ver}_amd64.deb"
    ));
    spec.write_deb(runner, &deb_path, TarCompression::Zstd)
        .map_err(|e| format!("Failed to build {SCX_SCHEDS_NORSE_DEB_NAME}: {e}"))
}

/// Unprivileged 1-click SCX Schedulers (`scx`) install flow for the detected host distribution
/// via [`install_curated_scx_for_distro_sync`].
pub fn install_curated_scx_sync(
    runner: &dyn CommandRunner,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let root = SysRoot::real();
    let profile = DistroProfile::detect(&root);
    install_curated_scx_for_distro_sync(
        runner,
        &root,
        &profile,
        cpu_level,
        keyring_path,
        staging_dir,
        respect_gate,
        on_progress,
    )
}

/// Distro-aware SCX Schedulers (`scx`) install flow:
/// * Refuses immediately with `system76-scheduler-conflict` when `profile.system76_scheduler_present`.
/// * Prefers native APT `scx` when available.
/// * Before falling back to CachyOS `scx-scheds`, checks `probe_sched_ext_support(root)` and
///   host `GLIBC` compatibility (`CACHYOS_MIN_HOST_GLIBC` + ELF64 `parse_elf64_abi_requirements`).
#[allow(clippy::too_many_arguments)]
pub fn install_curated_scx_for_distro_sync(
    runner: &dyn CommandRunner,
    root: &SysRoot,
    profile: &DistroProfile,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    if profile.system76_scheduler_present {
        return failed_helper_outcome(
            HelperVerb::Install,
            format!(
                "Refused (system76-scheduler-conflict): {} runs system76-scheduler; installing scx causes competing CPU scheduler policies.",
                profile.kind.display_name()
            ),
            Vec::new(),
        );
    }

    if apt_package_available(runner, "scx") {
        on_progress("Installing Debian APT package scx...".to_owned());
        let apt_req = HelperRequest::Install {
            packages: vec!["scx".to_owned()],
            allow_mixed_archives: false,
        };
        return run_helper_sync(runner, &apt_req, respect_gate);
    }

    let sched_ext = curated::probe_sched_ext_support(root);
    if !sched_ext.available {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            format!(
                "SCX Schedulers require kernel sched_ext support (CONFIG_SCHED_CLASS_EXT=y), which was not detected ({}).",
                sched_ext.summary
            ),
            Vec::new(),
        );
    }

    if let Some(host_glibc) = profile.abi.max_glibc_amd64
        && host_glibc < CACHYOS_MIN_HOST_GLIBC
    {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            format!(
                "Refusing CachyOS scx-scheds fallback: host {} ({}) GLIBC_{host_glibc} is below minimum GLIBC_{CACHYOS_MIN_HOST_GLIBC}.",
                profile.kind.display_name(),
                profile.base.slug()
            ),
            Vec::new(),
        );
    }

    if respect_gate {
        let gate_root = live_gate_root();
        if !is_helper_verb_open(HelperVerb::InstallLocalDeb, &gate_root) {
            let msg = format!(
                "SCX Schedulers 1-click install is ready, but privileged execution is currently in read-only mode ({}).",
                gate_closed_message(HelperVerb::InstallLocalDeb)
            );
            return HelperRunOutcome {
                verb: HelperVerb::InstallLocalDeb,
                exit: HelperExitKind::GateClosed(msg.clone()),
                events: Vec::new(),
                stderr: msg,
            };
        }
    }

    on_progress("Fetching tier-locked CachyOS repository indexes for scx-scheds...".to_owned());
    let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
    let mut indexes = match fetch_all_nvidia_repo_indexes(
        runner,
        &preferred_mirrors,
        cpu_level,
        keyring_path,
        staging_dir,
    ) {
        Ok(i) => i,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };
    if let Err(err) = ensure_cachyos_baseline_repo_index(
        runner,
        &preferred_mirrors,
        cpu_level,
        keyring_path,
        staging_dir,
        &mut indexes,
    ) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    let pkg = match find_cachyos_package_in_indexes(&indexes, "scx-scheds", cpu_level) {
        Ok(p) => p,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Downloading and GPG-verifying CachyOS {} ({})...",
        pkg.name, pkg.version
    ));
    let extracted_root = match download_verify_and_extract_cachyos_pkg(
        runner,
        &pkg,
        cpu_level,
        keyring_path,
        staging_dir,
    ) {
        Ok(dir) => dir,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    if let Some(host_glibc) = profile.abi.max_glibc_amd64 {
        match inspect_tree_elf64_max_glibc(&extracted_root) {
            Ok(Some(req)) if req > host_glibc => {
                return failed_helper_outcome(
                    HelperVerb::InstallLocalDeb,
                    format!(
                        "Refusing CachyOS scx-scheds ({}): requires GLIBC_{req}, but host {} ({}) provides GLIBC_{host_glibc}.",
                        pkg.version,
                        profile.kind.display_name(),
                        profile.base.slug()
                    ),
                    Vec::new(),
                );
            }
            Err(err) => {
                return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
            }
            _ => {}
        }
    }

    on_progress(format!(
        "Packaging verified scx-scheds {} into local Debian .deb...",
        pkg.version
    ));
    let out_dir = staging_dir.join("debs");
    let built = match build_scx_scheds_deb(runner, &extracted_root, &pkg.version, &out_dir) {
        Ok(b) => b,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Installing SHA-256 verified {}...",
        built
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("scx-scheds-norse.deb")
    ));
    let deb_req = HelperRequest::InstallLocalDeb {
        deb_path: built.path,
        sha256: built.sha256,
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &deb_req, respect_gate)
}

/// Repackages `/etc/ananicy.d/**` from an extracted CachyOS `cachyos-ananicy-rules` tree into a
/// clean `cachyos-ananicy-rules-norse_<ver>_all.deb` with `0644` `root:root` files.
pub fn build_cachyos_ananicy_rules_deb(
    runner: &dyn CommandRunner,
    extracted_root: &Path,
    upstream_version: &str,
    out_dir: &Path,
) -> Result<BuiltDeb, String> {
    let deb_ver = sanitize_arch_version_for_deb(upstream_version)?;
    let rules_root = extracted_root.join("etc/ananicy.d");
    if !rules_root.is_dir() {
        return Err(
            "Extracted cachyos-ananicy-rules archive is missing /etc/ananicy.d/.".to_owned(),
        );
    }

    let mut files = Vec::new();
    collect_regular_files_sorted(&rules_root, &rules_root, &mut files)?;
    if files.is_empty() {
        return Err(
            "Extracted cachyos-ananicy-rules archive contained no rule files under /etc/ananicy.d/."
                .to_owned(),
        );
    }

    let mut spec = DebPackageSpec::new(
        PackageName::parse(CACHYOS_ANANICY_RULES_NORSE_DEB_NAME).map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::all(),
        "debian-update local repackager <root@localhost>",
        "CachyOS ananicy-cpp priority rules repackaged from verified CachyOS archive",
    )
    .map_err(|e| e.to_string())?;
    spec.section = "misc".to_owned();
    spec.priority = "optional".to_owned();
    spec.depends = Some("ananicy-cpp".to_owned());
    spec.description_long = vec![
        "Curated CachyOS ananicy-cpp rules under /etc/ananicy.d/ for desktop and gaming workloads."
            .to_owned(),
        "Verified via CachyOS mirror SHA-256 digest and pinned OpenPGP signature before packaging."
            .to_owned(),
    ];

    for (rel, full_path) in files {
        let Some(rel_str) = rel.to_str() else {
            return Err(format!(
                "Non-UTF-8 rule path under /etc/ananicy.d: {}",
                rel.display()
            ));
        };
        let bytes = fs::read(&full_path)
            .map_err(|e| format!("Failed to read rule file {}: {e}", full_path.display()))?;
        spec.add_file(format!("/etc/ananicy.d/{rel_str}"), bytes, 0o644)
            .map_err(|e| e.to_string())?;
    }

    ensure_private_dir_no_symlink(out_dir, true)?;
    let safe_file_ver = deb_ver.replace(':', ".");
    let deb_path = out_dir.join(format!(
        "{CACHYOS_ANANICY_RULES_NORSE_DEB_NAME}_{safe_file_ver}_all.deb"
    ));
    spec.write_deb(runner, &deb_path, TarCompression::Zstd)
        .map_err(|e| format!("Failed to build {CACHYOS_ANANICY_RULES_NORSE_DEB_NAME}: {e}"))
}

/// Unprivileged 1-click Ananicy-Cpp + CachyOS rules staging & install flow for the detected
/// host distribution via [`install_curated_ananicy_for_distro_sync`].
pub fn install_curated_ananicy_sync(
    runner: &dyn CommandRunner,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let profile = DistroProfile::detect(&SysRoot::real());
    install_curated_ananicy_for_distro_sync(
        runner,
        &profile,
        cpu_level,
        keyring_path,
        staging_dir,
        respect_gate,
        on_progress,
    )
}

/// Distro-aware Ananicy-Cpp + CachyOS rules staging & install flow.
/// Refuses immediately with `system76-scheduler-conflict` when `profile.system76_scheduler_present`.
pub fn install_curated_ananicy_for_distro_sync(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    if profile.system76_scheduler_present {
        return failed_helper_outcome(
            HelperVerb::Install,
            format!(
                "Refused (system76-scheduler-conflict): {} runs system76-scheduler; installing ananicy-cpp causes competing process scheduler policies.",
                profile.kind.display_name()
            ),
            Vec::new(),
        );
    }

    if respect_gate {
        let root = live_gate_root();
        for verb in [HelperVerb::Install, HelperVerb::InstallLocalDeb] {
            if !is_helper_verb_open(verb, &root) {
                let msg = format!(
                    "Ananicy-Cpp + CachyOS rules install is ready, but privileged execution is currently in read-only mode ({}).",
                    gate_closed_message(verb)
                );
                return HelperRunOutcome {
                    verb,
                    exit: HelperExitKind::GateClosed(msg.clone()),
                    events: Vec::new(),
                    stderr: msg,
                };
            }
        }
    }

    on_progress("Checking Debian APT availability for ananicy-cpp...".to_owned());
    if !apt_package_available(runner, "ananicy-cpp") {
        return failed_helper_outcome(
            HelperVerb::Install,
            "Package ananicy-cpp was not found in your configured Debian APT repositories."
                .to_owned(),
            Vec::new(),
        );
    }

    on_progress("Fetching CachyOS x86_64/cachyos index for cachyos-ananicy-rules...".to_owned());
    let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
    let mut indexes = Vec::new();
    if let Err(err) = ensure_cachyos_baseline_repo_index(
        runner,
        &preferred_mirrors,
        cpu_level,
        keyring_path,
        staging_dir,
        &mut indexes,
    ) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    let pkg = match find_cachyos_package_in_indexes(&indexes, "cachyos-ananicy-rules", cpu_level) {
        Ok(p) => p,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Downloading and GPG-verifying {} ({})...",
        pkg.name, pkg.version
    ));
    let extracted_root = match download_verify_and_extract_cachyos_pkg(
        runner,
        &pkg,
        cpu_level,
        keyring_path,
        staging_dir,
    ) {
        Ok(dir) => dir,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Packaging verified cachyos-ananicy-rules {} into local Debian .deb...",
        pkg.version
    ));
    let out_dir = staging_dir.join("debs");
    let built =
        match build_cachyos_ananicy_rules_deb(runner, &extracted_root, &pkg.version, &out_dir) {
            Ok(b) => b,
            Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
        };

    let mut all_events = Vec::new();
    on_progress("Installing Debian APT package ananicy-cpp...".to_owned());
    let apt_req = HelperRequest::Install {
        packages: vec!["ananicy-cpp".to_owned()],
        allow_mixed_archives: false,
    };
    let apt_outcome = run_helper_sync(runner, &apt_req, respect_gate);
    all_events.extend(apt_outcome.events.iter().cloned());
    if apt_outcome.exit != HelperExitKind::Succeeded {
        return apt_outcome;
    }

    on_progress(format!(
        "Installing SHA-256 verified {}...",
        built
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("cachyos-ananicy-rules-norse.deb")
    ));
    let deb_req = HelperRequest::InstallLocalDeb {
        deb_path: built.path,
        sha256: built.sha256,
        allow_mixed_archives: false,
    };
    let mut deb_outcome = run_helper_sync(runner, &deb_req, respect_gate);
    all_events.extend(deb_outcome.events);
    deb_outcome.events = all_events;
    deb_outcome
}

/// Curated desktop/gaming applications sourced directly from GPG+SHA-256 verified CachyOS
/// repositories and repackaged locally into clean Debian `.deb` packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CachyosCuratedApp {
    /// GOverlay (MangoHud / vkBasalt GUI).
    GOverlay,
    /// Faugus Launcher (UMU / Proton game launcher).
    FaugusLauncher,
    /// Heroic Games Launcher (Epic / GOG / Amazon launcher).
    HeroicGamesLauncher,
    /// Lutris (Wine / Proton / emulator game manager).
    Lutris,
    /// ProtonPlus (Proton-GE / Proton-CachyOS / Wine compatibility tool manager).
    ProtonPlus,
}

impl CachyosCuratedApp {
    /// Curated catalog identifier matching `debian_update_core::curated`.
    pub const fn catalog_id(self) -> &'static str {
        match self {
            Self::GOverlay => "goverlay",
            Self::FaugusLauncher => "faugus-launcher",
            Self::HeroicGamesLauncher => "heroic",
            Self::Lutris => "lutris",
            Self::ProtonPlus => "protonplus",
        }
    }

    /// Candidate Arch/CachyOS package names searched in tier-locked CachyOS `.db` indexes.
    pub const fn cachyos_pkg_names(self) -> &'static [&'static str] {
        match self {
            Self::GOverlay => &["goverlay"],
            Self::FaugusLauncher => &["faugus-launcher"],
            Self::HeroicGamesLauncher => &["heroic-games-launcher-bin", "heroic-games-launcher"],
            Self::Lutris => &["lutris"],
            Self::ProtonPlus => &["protonplus"],
        }
    }

    /// Output Debian package name for the locally built `.deb`.
    pub const fn deb_name(self) -> &'static str {
        match self {
            Self::GOverlay => "goverlay",
            Self::FaugusLauncher => "faugus-launcher",
            Self::HeroicGamesLauncher => "heroic",
            Self::Lutris => "lutris",
            Self::ProtonPlus => "protonplus",
        }
    }

    /// Human-readable display label for progress toasts and install queues.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::GOverlay => "GOverlay (CachyOS)",
            Self::FaugusLauncher => "Faugus Launcher (CachyOS)",
            Self::HeroicGamesLauncher => "Heroic Games Launcher (CachyOS)",
            Self::Lutris => "Lutris (CachyOS)",
            Self::ProtonPlus => "ProtonPlus (CachyOS)",
        }
    }

    const fn deb_summary(self) -> &'static str {
        match self {
            Self::GOverlay => "Graphical overlay manager for MangoHud and vkBasalt (CachyOS)",
            Self::FaugusLauncher => {
                "Lightweight Windows game launcher using UMU and Proton (CachyOS)"
            }
            Self::HeroicGamesLauncher => {
                "Native launcher for Epic, GOG, and Amazon Games (CachyOS)"
            }
            Self::Lutris => "Open gaming platform for Wine, Proton, and emulators (CachyOS)",
            Self::ProtonPlus => "Compatibility tool manager for Proton and Wine builds (CachyOS)",
        }
    }

    const fn deb_depends(self) -> &'static str {
        match self {
            Self::GOverlay => "mangohud, libqt6pas6 | libqt6pas5, vulkan-tools, mesa-utils",
            Self::FaugusLauncher => {
                "python3, python3-gi, gir1.2-gtk-3.0, python3-requests, python3-pil, python3-psutil, xdg-utils, cabextract, unzip"
            }
            Self::HeroicGamesLauncher => {
                "libgtk-3-0t64 | libgtk-3-0, libnss3, libasound2t64 | libasound2, libxss1, libgbm1"
            }
            Self::Lutris => {
                "python3, python3-gi, gir1.2-gtk-3.0, python3-yaml, python3-requests, python3-pil, python3-lxml, python3-magic, python3-dbus, python3-distro, psmisc, cabextract, unzip, curl"
            }
            Self::ProtonPlus => {
                "libgtk-4-1, libadwaita-1-0, libjson-glib-1.0-0, libsoup-3.0-0, libarchive13t64 | libarchive13, libgee-0.8-2"
            }
        }
    }
}

/// Maps an extracted Arch/CachyOS relative path (e.g. `usr/lib/python3.13/site-packages/lutris/...`)
/// to its Debian destination path (`/usr/lib/python3/dist-packages/lutris/...`), rejecting
/// Arch metadata files and disallowed system prefixes.
pub fn remap_cachyos_app_dest_path(rel: &Path) -> Option<String> {
    let raw = rel.to_str()?;
    let trimmed = raw.trim_start_matches("./").trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    // Remap Arch Python site-packages to Debian's standard /usr/lib/python3/dist-packages/.
    if let Some(after_usr_lib) = trimmed.strip_prefix("usr/lib/")
        && let Some((py_dir, rest)) = after_usr_lib.split_once('/')
        && py_dir.starts_with("python3.")
        && let Some(pkg_rel) = rest.strip_prefix("site-packages/")
    {
        return Some(format!("/usr/lib/python3/dist-packages/{pkg_rel}"));
    }
    // Allow strictly /usr/bin, /usr/share, /usr/lib/<app>, and /opt/<app>.
    if trimmed.starts_with("usr/bin/")
        || trimmed.starts_with("usr/share/")
        || trimmed.starts_with("usr/lib/")
        || trimmed.starts_with("opt/")
    {
        return Some(format!("/{trimmed}"));
    }
    None
}

fn collect_cachyos_tree_entries(
    base: &Path,
    dir: &Path,
    files: &mut Vec<(PathBuf, PathBuf, u32)>,
    symlinks: &mut Vec<(PathBuf, String)>,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory {}: {e}", dir.display()))?;
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    children.sort();
    for path in children {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(base)
            .map_err(|e| format!("Failed to strip prefix for {}: {e}", path.display()))?
            .to_path_buf();
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&path)
                && let Some(t_str) = target.to_str()
                && !t_str.is_empty()
                && !t_str.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                symlinks.push((rel, t_str.to_owned()));
            }
        } else if meta.is_dir() {
            collect_cachyos_tree_entries(base, &path, files, symlinks)?;
        } else if meta.is_file() {
            let raw_mode = meta.permissions().mode();
            let mode = if (raw_mode & 0o111) != 0 {
                0o755
            } else {
                0o644
            };
            files.push((rel, path, mode));
        }
    }
    Ok(())
}

/// Repackages an extracted GPG+SHA-256 verified CachyOS application tree into a local Debian
/// `<deb_name>_<ver>_amd64.deb` with Debian Python `dist-packages` remapping and safe ownership.
pub fn build_cachyos_curated_app_deb(
    runner: &dyn CommandRunner,
    app: CachyosCuratedApp,
    extracted_root: &Path,
    upstream_version: &str,
    out_dir: &Path,
) -> Result<BuiltDeb, String> {
    let base_ver = sanitize_arch_version_for_deb(upstream_version)?;
    let deb_ver = format!("{base_ver}+cachyos1");
    let mut spec = DebPackageSpec::new(
        PackageName::parse(app.deb_name()).map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::amd64(),
        "debian-update local repackager <root@localhost>",
        app.deb_summary(),
    )
    .map_err(|e| e.to_string())?;
    spec.section = "games".to_owned();
    spec.priority = "optional".to_owned();
    spec.depends = Some(app.deb_depends().to_owned());
    spec.replaces = Some(app.deb_name().to_owned());
    spec.description_long = vec![
        format!(
            "{} repackaged locally from verified CachyOS repositories.",
            app.display_name()
        ),
        "Verified via CachyOS mirror SHA-256 digest and pinned OpenPGP signature before packaging."
            .to_owned(),
    ];

    let mut files = Vec::new();
    let mut symlinks = Vec::new();
    collect_cachyos_tree_entries(extracted_root, extracted_root, &mut files, &mut symlinks)?;

    let mut payload_count = 0usize;
    for (rel, full_path, mode) in files {
        let Some(dest) = remap_cachyos_app_dest_path(&rel) else {
            continue;
        };
        let bytes = fs::read(&full_path)
            .map_err(|e| format!("Failed to read {}: {e}", full_path.display()))?;
        let final_mode = if dest.starts_with("/usr/bin/") {
            0o755
        } else {
            mode
        };
        spec.add_file(dest, bytes, final_mode)
            .map_err(|e| e.to_string())?;
        payload_count += 1;
    }
    for (rel, target) in symlinks {
        let Some(dest) = remap_cachyos_app_dest_path(&rel) else {
            continue;
        };
        if spec.add_symlink(dest, target).is_ok() {
            payload_count += 1;
        }
    }
    if payload_count == 0 {
        return Err(format!(
            "Extracted CachyOS archive for {} contained no installable files.",
            app.display_name()
        ));
    }

    ensure_private_dir_no_symlink(out_dir, true)?;
    let safe_ver = deb_ver.replace(':', ".");
    let deb_path = out_dir.join(format!("{}_{safe_ver}_amd64.deb", app.deb_name()));
    spec.write_deb(runner, &deb_path, TarCompression::Zstd)
        .map_err(|e| format!("Failed to build {} .deb: {e}", app.deb_name()))
}

fn check_local_deb_host_glibc_compat(
    runner: &dyn CommandRunner,
    deb_path: &Path,
    profile: &DistroProfile,
    staging_dir: &Path,
) -> Result<(), String> {
    let Some(host_glibc) = profile.abi.max_glibc_amd64 else {
        return Ok(());
    };
    let inspect_dir = staging_dir.join("deb-abi-inspect");
    let _ = fs::remove_dir_all(&inspect_dir);
    ensure_private_dir_no_symlink(&inspect_dir, true)?;
    let deb_str = deb_path
        .to_str()
        .ok_or_else(|| "Non-UTF-8 .deb path.".to_owned())?;
    let dir_str = inspect_dir
        .to_str()
        .ok_or_else(|| "Non-UTF-8 inspect directory path.".to_owned())?;
    let extract_cmd = Cmd::parsed(DPKG_DEB_BIN)
        .args(["-x", "--", deb_str, dir_str])
        .timeout(Duration::from_secs(60));
    let Ok(out) = runner.run(&extract_cmd) else {
        let _ = fs::remove_dir_all(&inspect_dir);
        return Ok(());
    };
    if !out.success() {
        let _ = fs::remove_dir_all(&inspect_dir);
        return Ok(());
    }
    let res = match inspect_tree_elf64_max_glibc(&inspect_dir)? {
        Some(req) if req > host_glibc => Err(format!(
            "Refusing {}: requires GLIBC_{req}, which exceeds {} ({}) host GLIBC_{host_glibc}.",
            deb_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("package.deb"),
            profile.kind.display_name(),
            profile.base.slug()
        )),
        _ => Ok(()),
    };
    let _ = fs::remove_dir_all(&inspect_dir);
    res
}

fn install_github_vendor_deb_sync(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    spec: &CuratedGitHubUpdateSpec,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    if respect_gate {
        let root = live_gate_root();
        if !is_helper_verb_open(HelperVerb::InstallLocalDeb, &root) {
            let msg = format!(
                "{} install is ready, but privileged execution is currently in read-only mode ({}).",
                spec.display_name,
                gate_closed_message(HelperVerb::InstallLocalDeb)
            );
            return HelperRunOutcome {
                verb: HelperVerb::InstallLocalDeb,
                exit: HelperExitKind::GateClosed(msg.clone()),
                events: Vec::new(),
                stderr: msg,
            };
        }
    }

    on_progress(format!(
        "Checking latest {} release on GitHub...",
        spec.display_name
    ));
    let json = match fetch_github_release_json(runner, spec.releases_api_url, spec.allowed_hosts) {
        Ok(j) => j,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    let asset = match select_github_deb_asset(&json, spec.asset_match_patterns, spec.allowed_hosts)
    {
        Ok(a) => a,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Downloading {} {} ({})...",
        spec.display_name, asset.tag_name, asset.asset_name
    ));
    let deb_path = staging_dir.join(&asset.asset_name);
    let dl_cmd = match cachyos_mirror::curl_fetch_to_file_cmd(
        &asset.download_url,
        &deb_path,
        spec.max_download_bytes,
        LACT_DOWNLOAD_TIMEOUT,
    ) {
        Ok(c) => c,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };
    let dl_out = match runner.run(&dl_cmd) {
        Ok(o) => o,
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Could not start {} .deb download: {err}", spec.display_name),
                Vec::new(),
            );
        }
    };
    if dl_out.timed_out || !dl_out.success() {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            format!(
                "Failed to download {} ({}): {}",
                spec.display_name,
                asset.asset_name,
                dl_out.stderr_text().trim()
            ),
            Vec::new(),
        );
    }

    if spec.check_host_glibc_elf
        && let Err(err) = check_local_deb_host_glibc_compat(runner, &deb_path, profile, staging_dir)
    {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    let (sha256, bytes) = match debbuild::sha256_file(&deb_path, spec.max_download_bytes) {
        Ok(pair) => pair,
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!(
                    "Failed to hash downloaded {} .deb: {err}",
                    spec.display_name
                ),
                Vec::new(),
            );
        }
    };
    if bytes == 0 {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            format!(
                "Downloaded {} package {} is empty.",
                spec.display_name, asset.asset_name
            ),
            Vec::new(),
        );
    }
    if let Err(err) = ensure_local_deb_mode_0644(&deb_path) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    on_progress(format!(
        "Installing SHA-256 verified {} {} ({})...",
        spec.display_name, asset.tag_name, asset.asset_name
    ));
    let deb_req = HelperRequest::InstallLocalDeb {
        deb_path,
        sha256,
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &deb_req, respect_gate)
}

/// Distro-aware PPA-free GitHub Releases installer for curated applications (`lact`, `mangohud`,
/// `heroic`, `faugus-launcher`, `lutris`, `goverlay`).
pub fn install_curated_github_app_sync(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    spec: &CuratedGitHubUpdateSpec,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    install_curated_github_app_with_progress(
        runner,
        profile,
        spec,
        staging_dir,
        respect_gate,
        None,
        on_progress,
    )
}

fn install_curated_github_app_with_progress(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    spec: &CuratedGitHubUpdateSpec,
    staging_dir: &Path,
    respect_gate: bool,
    tx: Option<&Sender<ActionEvent>>,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let speed_watcher =
        StagingSpeedWatcherGuard::start(staging_dir, &[".deb", ".tar.gz", ".tar.xz"], tx);
    let out = match spec.id {
        "lact" => install_curated_lact_for_distro_sync(
            runner,
            profile,
            staging_dir,
            respect_gate,
            on_progress,
        ),
        "mangohud" => install_curated_mangohud_for_distro_sync(
            runner,
            profile,
            CpuLevel::Baseline,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            staging_dir,
            respect_gate,
            on_progress,
        ),
        _ => match spec.asset_kind {
            CuratedGitHubAssetKind::VendorDeb => install_github_vendor_deb_sync(
                runner,
                profile,
                spec,
                staging_dir,
                respect_gate,
                on_progress,
            ),
            CuratedGitHubAssetKind::PrivateOptTarball => {
                if let Some(apt_pkg) = spec.native_apt_pkg_name
                    && apt_package_available(runner, apt_pkg)
                {
                    on_progress(format!(
                        "Installing native APT package {apt_pkg} for {}...",
                        spec.display_name
                    ));
                    let req = HelperRequest::Install {
                        packages: vec![apt_pkg.to_owned()],
                        allow_mixed_archives: false,
                    };
                    return run_helper_sync(runner, &req, respect_gate);
                }

                // Check if upstream release also attaches a .deb before refusing/guiding.
                if let Ok(json) =
                    fetch_github_release_json(runner, spec.releases_api_url, spec.allowed_hosts)
                    && select_github_deb_asset(&json, &[".deb"], spec.allowed_hosts).is_ok()
                {
                    let deb_spec = CuratedGitHubUpdateSpec {
                        asset_kind: CuratedGitHubAssetKind::VendorDeb,
                        asset_match_patterns: &[".deb"],
                        ..*spec
                    };
                    return install_github_vendor_deb_sync(
                        runner,
                        profile,
                        &deb_spec,
                        staging_dir,
                        respect_gate,
                        on_progress,
                    );
                }

                let guidance = match spec.id {
                    "lutris" => "Lutris has no official GitHub .deb in the latest release and native APT 'lutris' is unavailable; install via Flathub (`flatpak install --system flathub net.lutris.Lutris`).".to_owned(),
                    "goverlay" => format!(
                        "Refusing unverified binary repack of {} on {} ({}): native APT 'goverlay' is unavailable and host Qt6/glibc ABI must be respected.",
                        spec.display_name,
                        profile.kind.display_name(),
                        profile.base.slug()
                    ),
                    _ => format!(
                        "No compatible .deb or native APT package found for {}.",
                        spec.display_name
                    ),
                };
                failed_helper_outcome(HelperVerb::InstallLocalDeb, guidance, Vec::new())
            }
        },
    };
    if let Some(w) = speed_watcher {
        w.finish();
    }
    out
}

/// Upgrades installed curated GitHub-delivered apps (such as LACT, MangoHud bundle, Heroic,
/// Faugus Launcher, or Lutris) that have newer GitHub Releases available.
pub fn upgrade_curated_github_apps_sync(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    updates: &[CuratedAppUpdateInfo],
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> Option<HelperRunOutcome> {
    upgrade_curated_github_apps_with_progress(
        runner,
        profile,
        updates,
        respect_gate,
        None,
        on_progress,
    )
}

fn upgrade_curated_github_apps_with_progress(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    updates: &[CuratedAppUpdateInfo],
    respect_gate: bool,
    tx: Option<&Sender<ActionEvent>>,
    on_progress: &mut dyn FnMut(String),
) -> Option<HelperRunOutcome> {
    let mut last_outcome = None;
    for item in updates {
        let Some(spec) = curated_apps::find_curated_github_update_spec(&item.id) else {
            continue;
        };
        on_progress(format!(
            "Updating {} from {} to {}...",
            item.display_name, item.installed_version, item.available_version
        ));
        let out = match create_private_temp_staging(&format!("curated-upd-{}", item.id)) {
            Ok(staging) => {
                let res = install_curated_github_app_with_progress(
                    runner,
                    profile,
                    spec,
                    &staging,
                    respect_gate,
                    tx,
                    on_progress,
                );
                let _ = fs::remove_dir_all(&staging);
                res
            }
            Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
        };
        let failed = out.exit != HelperExitKind::Succeeded;
        last_outcome = Some(out);
        if failed {
            break;
        }
    }
    last_outcome
}

/// Unprivileged 1-click curated app install flow for the detected host distribution via
/// [`install_curated_cachyos_app_for_distro_sync`].
pub fn install_curated_cachyos_app_sync(
    runner: &dyn CommandRunner,
    app: CachyosCuratedApp,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    let profile = DistroProfile::detect(&SysRoot::real());
    install_curated_cachyos_app_for_distro_sync(
        runner,
        &profile,
        app,
        cpu_level,
        keyring_path,
        staging_dir,
        respect_gate,
        on_progress,
    )
}

/// Distro-aware curated desktop/gaming app install flow:
/// * **Pure Debian Sid (`DebianBase::Sid`):** GPG+SHA-256 verified CachyOS repackaging.
/// * **All other distros (Ubuntu, Mint, Pop!_OS, Debian 13/Testing, LMDE, MX, Devuan):**
///   NEVER installs CachyOS Arch binary repacks! Routes:
///   - `HeroicGamesLauncher` / `FaugusLauncher` / `Lutris` -> [`install_curated_github_app_sync`]
///   - `ProtonPlus` -> Flathub `--system` Flatpak (`com.vysp3r.ProtonPlus`)
///   - `GOverlay` -> native APT `goverlay` or clean refusal.
#[allow(clippy::too_many_arguments)]
pub fn install_curated_cachyos_app_for_distro_sync(
    runner: &dyn CommandRunner,
    profile: &DistroProfile,
    app: CachyosCuratedApp,
    cpu_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    if !profile.kind.is_pure_debian() || profile.base != DebianBase::Sid {
        match app {
            CachyosCuratedApp::HeroicGamesLauncher
            | CachyosCuratedApp::FaugusLauncher
            | CachyosCuratedApp::Lutris => {
                if let Some(spec) = curated_apps::find_curated_github_update_spec(app.catalog_id())
                {
                    return install_curated_github_app_sync(
                        runner,
                        profile,
                        spec,
                        staging_dir,
                        respect_gate,
                        on_progress,
                    );
                }
                return failed_helper_outcome(
                    HelperVerb::InstallLocalDeb,
                    format!(
                        "No upstream GitHub delivery spec registered for {}.",
                        app.catalog_id()
                    ),
                    Vec::new(),
                );
            }
            CachyosCuratedApp::ProtonPlus => {
                on_progress(
                    "Installing ProtonPlus via Flathub (--system Flatpak com.vysp3r.ProtonPlus)..."
                        .to_owned(),
                );
                return match run_flatpak_install(runner, "com.vysp3r.ProtonPlus") {
                    Ok(_) => HelperRunOutcome {
                        verb: HelperVerb::Install,
                        exit: HelperExitKind::Succeeded,
                        events: Vec::new(),
                        stderr: String::new(),
                    },
                    Err(err) => failed_helper_outcome(
                        HelperVerb::Install,
                        format!(
                            "ProtonPlus Flatpak (--system com.vysp3r.ProtonPlus) failed: {err}."
                        ),
                        Vec::new(),
                    ),
                };
            }
            CachyosCuratedApp::GOverlay => {
                if apt_package_available(runner, "goverlay") {
                    on_progress("Installing native APT package goverlay...".to_owned());
                    let req = HelperRequest::Install {
                        packages: vec!["goverlay".to_owned()],
                        allow_mixed_archives: false,
                    };
                    return run_helper_sync(runner, &req, respect_gate);
                }
                return failed_helper_outcome(
                    HelperVerb::InstallLocalDeb,
                    format!(
                        "Refusing CachyOS/Arch GOverlay binary repack outside pure Debian Sid ({} {}): host glibc/Qt6 ABI would be violated and native APT 'goverlay' is unavailable.",
                        profile.kind.display_name(),
                        profile.base.slug()
                    ),
                    Vec::new(),
                );
            }
        }
    }

    if respect_gate {
        let root = live_gate_root();
        if !is_helper_verb_open(HelperVerb::InstallLocalDeb, &root) {
            let msg = format!(
                "{} install is ready, but privileged execution is currently in read-only mode ({}).",
                app.display_name(),
                gate_closed_message(HelperVerb::InstallLocalDeb)
            );
            return HelperRunOutcome {
                verb: HelperVerb::InstallLocalDeb,
                exit: HelperExitKind::GateClosed(msg.clone()),
                events: Vec::new(),
                stderr: msg,
            };
        }
    }

    on_progress(format!(
        "Fetching tier-locked CachyOS repository indexes for {}...",
        app.display_name()
    ));
    let preferred_mirrors = crate::config::load_preferred_cachyos_mirrors();
    let mut indexes = match fetch_all_nvidia_repo_indexes(
        runner,
        &preferred_mirrors,
        cpu_level,
        keyring_path,
        staging_dir,
    ) {
        Ok(i) => i,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };
    if let Err(err) = ensure_cachyos_baseline_repo_index(
        runner,
        &preferred_mirrors,
        cpu_level,
        keyring_path,
        staging_dir,
        &mut indexes,
    ) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    let mut found_pkg = None;
    for &candidate in app.cachyos_pkg_names() {
        if let Ok(p) = find_cachyos_package_in_indexes(&indexes, candidate, cpu_level) {
            found_pkg = Some(p);
            break;
        }
    }
    let Some(pkg) = found_pkg else {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            format!(
                "Could not find {} ({}) in tier-locked CachyOS repositories.",
                app.display_name(),
                app.cachyos_pkg_names().join(" / ")
            ),
            Vec::new(),
        );
    };

    on_progress(format!(
        "Downloading and GPG-verifying CachyOS {} ({})...",
        pkg.name, pkg.version
    ));
    let extracted_root = match download_verify_and_extract_cachyos_pkg(
        runner,
        &pkg,
        cpu_level,
        keyring_path,
        staging_dir,
    ) {
        Ok(dir) => dir,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Packaging CachyOS {} ({}) into local Debian .deb...",
        app.display_name(),
        pkg.version
    ));
    let out_dir = staging_dir.join("debs");
    let built =
        match build_cachyos_curated_app_deb(runner, app, &extracted_root, &pkg.version, &out_dir) {
            Ok(b) => b,
            Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
        };

    on_progress(format!(
        "Installing SHA-256 verified {}...",
        app.display_name()
    ));
    let deb_req = HelperRequest::InstallLocalDeb {
        deb_path: built.path,
        sha256: built.sha256,
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &deb_req, respect_gate)
}

/// Validates a minimal Debian Hyprland barebones package list (non-empty, valid Debian package
/// names via [`helper::validate_request`], and strictly excluding Noctalia).
pub fn validate_hyprland_barebones_packages(packages: &[String]) -> Result<(), String> {
    if packages.is_empty() {
        return Err("No Hyprland barebones packages were specified.".to_owned());
    }
    for pkg in packages {
        if pkg.to_ascii_lowercase().contains("noctalia") {
            return Err(format!(
                "Hyprland barebones install must not include Noctalia package {pkg:?}."
            ));
        }
    }
    let probe = HelperRequest::Install {
        packages: packages.to_vec(),
        allow_mixed_archives: false,
    };
    helper::validate_request(&probe).map_err(|e| e.to_string())
}

/// Installs the minimal Debian Hyprland barebones package set via `HelperRequest::Install` (no
/// Noctalia).
pub fn install_hyprland_barebones_sync(
    runner: &dyn CommandRunner,
    packages: &[String],
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    if let Err(err) = validate_hyprland_barebones_packages(packages) {
        return failed_helper_outcome(HelperVerb::Install, err, Vec::new());
    }
    on_progress(format!(
        "Installing {} minimal Debian Hyprland package(s) via APT...",
        packages.len()
    ));
    let req = HelperRequest::Install {
        packages: packages.to_vec(),
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &req, respect_gate)
}

/// Builds the isolated `norse-limine-bin_<ver>-1~norse1_amd64.deb` strictly under
/// `/opt/norse-apps/limine/` from an extracted official `limine-binary` directory, verifying
/// `Enrollment::Unenrolled` on `BOOTX64.EFI`.
pub fn build_norse_limine_bin_deb(
    runner: &dyn CommandRunner,
    src_root: &Path,
    version: &str,
    out_dir: &Path,
) -> Result<BuiltDeb, String> {
    let efi_path = ["BOOTX64.EFI", "bin/BOOTX64.EFI", "share/limine/BOOTX64.EFI"]
        .iter()
        .map(|rel| src_root.join(rel))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            format!(
                "Limine archive did not contain BOOTX64.EFI under {}.",
                src_root.display()
            )
        })?;
    let efi_bytes =
        fs::read(&efi_path).map_err(|e| format!("Failed to read {}: {e}", efi_path.display()))?;
    if debian_update_core::limine::inspect_enrollment(&efi_bytes)
        != debian_update_core::limine::Enrollment::Unenrolled
    {
        return Err(
            "Limine BOOTX64.EFI failed Enrollment::Unenrolled verification (++CONFIG_B2SUM_SIGNATURE++ + 128 zeros)."
                .to_owned(),
        );
    }

    let cli_path = ["bin/limine", "limine"]
        .iter()
        .map(|rel| src_root.join(rel))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            format!(
                "Compiled limine CLI binary not found under {}.",
                src_root.display()
            )
        })?;
    let cli_bytes =
        fs::read(&cli_path).map_err(|e| format!("Failed to read {}: {e}", cli_path.display()))?;
    if cli_bytes.is_empty() {
        return Err("Compiled limine CLI binary is empty.".to_owned());
    }

    let license_path = ["LICENSE", "LICENSE.md", "COPYING"]
        .iter()
        .map(|rel| src_root.join(rel))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            format!(
                "Limine archive did not contain LICENSE under {}.",
                src_root.display()
            )
        })?;
    let license_bytes = fs::read(&license_path)
        .map_err(|e| format!("Failed to read {}: {e}", license_path.display()))?;

    let deb_ver = format!("{version}-1~norse1");
    let mut spec = DebPackageSpec::new(
        PackageName::parse(LIMINE_BIN_PACKAGE_NAME).map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::amd64(),
        "debian-update local repackager <root@localhost>",
        "Isolated Limine UEFI bootloader runtime and CLI (Norse)",
    )
    .map_err(|e| e.to_string())?;
    spec.section = "admin".to_owned();
    spec.priority = "optional".to_owned();
    spec.depends = Some("libc6".to_owned());
    spec.description_long = vec![
        "Upstream Limine host CLI and unenrolled UEFI binary packaged strictly under /opt/norse-apps/limine/."
            .to_owned(),
        "Zero-conflict coexistence with Debian GRUB, shim-signed, and rEFInd.".to_owned(),
    ];
    spec.add_file("/opt/norse-apps/limine/bin/limine", cli_bytes, 0o755)
        .map_err(|e| e.to_string())?;
    spec.add_file("/opt/norse-apps/limine/share/BOOTX64.EFI", efi_bytes, 0o644)
        .map_err(|e| e.to_string())?;
    spec.add_file("/opt/norse-apps/limine/share/LICENSE", license_bytes, 0o644)
        .map_err(|e| e.to_string())?;

    ensure_private_dir_no_symlink(out_dir, true)?;
    let deb_path = out_dir.join(format!("{LIMINE_BIN_PACKAGE_NAME}_{deb_ver}_amd64.deb"));
    spec.write_deb(runner, &deb_path, TarCompression::Zstd)
        .map_err(|e| format!("Failed to build {LIMINE_BIN_PACKAGE_NAME} .deb: {e}"))
}

/// 1-click unprivileged download, SHA-256 verification, host `limine` CLI build, unenrolled EFI
/// check, isolated `.deb` packaging, and `HelperRequest::InstallLocalDeb` installation of
/// `norse-limine-bin`.
pub fn install_limine_binary_sync(
    runner: &dyn CommandRunner,
    staging_dir: &Path,
    respect_gate: bool,
    on_progress: &mut dyn FnMut(String),
) -> HelperRunOutcome {
    if let Err(err) = ensure_private_dir_no_symlink(staging_dir, true) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }

    let url = format!(
        "https://github.com/limine-bootloader/limine/releases/download/v{LIMINE_PINNED_VERSION}/limine-binary.tar.gz"
    );
    let tarball = staging_dir.join(format!("limine-binary-{LIMINE_PINNED_VERSION}.tar.gz"));
    on_progress(format!(
        "Downloading Limine {LIMINE_PINNED_VERSION} official release archive..."
    ));
    let dl_cmd = match cachyos_mirror::curl_fetch_to_file_cmd(
        &url,
        &tarball,
        LIMINE_MAX_TARBALL_BYTES,
        LIMINE_DOWNLOAD_TIMEOUT,
    ) {
        Ok(cmd) => cmd,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };
    match runner.run(&dl_cmd) {
        Ok(out) if out.success() && !out.timed_out => {}
        Ok(out) => {
            let err = out.stderr_text();
            let detail = err.trim();
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                if detail.is_empty() {
                    format!("Failed to download Limine {LIMINE_PINNED_VERSION} archive.")
                } else {
                    format!("Failed to download Limine {LIMINE_PINNED_VERSION}: {detail}")
                },
                Vec::new(),
            );
        }
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Could not start Limine download: {err}"),
                Vec::new(),
            );
        }
    }

    on_progress("Verifying SHA-256 checksum of Limine archive...".to_owned());
    let (actual_sha, _bytes) = match debbuild::sha256_file(&tarball, LIMINE_MAX_TARBALL_BYTES) {
        Ok(s) => s,
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Failed to hash downloaded Limine archive: {err}"),
                Vec::new(),
            );
        }
    };
    if !actual_sha.eq_ignore_ascii_case(LIMINE_PINNED_SHA256) {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            format!("Limine SHA-256 mismatch: expected {LIMINE_PINNED_SHA256}, got {actual_sha}."),
            Vec::new(),
        );
    }

    let extract_dir = staging_dir.join("src");
    if let Err(err) = ensure_private_dir_no_symlink(&extract_dir, true) {
        return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new());
    }
    on_progress("Extracting Limine archive in private staging directory...".to_owned());
    let tar_status = Command::new("/usr/bin/tar")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&extract_dir)
        .arg("-xzf")
        .arg(&tarball)
        .output();
    match tar_status {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Failed to extract Limine archive: {}", err.trim()),
                Vec::new(),
            );
        }
        Err(err) => {
            return failed_helper_outcome(
                HelperVerb::InstallLocalDeb,
                format!("Could not run /usr/bin/tar: {err}"),
                Vec::new(),
            );
        }
    }

    let src_root = [
        extract_dir.join("limine-binary"),
        extract_dir.join(format!("limine-{LIMINE_PINNED_VERSION}")),
        extract_dir.join(format!("limine-{LIMINE_PINNED_VERSION}-binary")),
    ]
    .into_iter()
    .find(|p| p.is_dir())
    .or_else(|| {
        fs::read_dir(&extract_dir)
            .ok()?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.is_dir())
    });
    let Some(src_root) = src_root else {
        return failed_helper_outcome(
            HelperVerb::InstallLocalDeb,
            "Extracted Limine archive had no top-level directory.".to_owned(),
            Vec::new(),
        );
    };

    // Build host `limine` CLI if not prebuilt in the binary tarball.
    if !src_root.join("limine").is_file() && !src_root.join("bin/limine").is_file() {
        on_progress("Compiling Limine host CLI (limine.c)...".to_owned());
        let limine_c = src_root.join("limine.c");
        let build_res = if limine_c.is_file() {
            Command::new("/usr/bin/cc")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .current_dir(&src_root)
                .args(["-O2", "-o", "limine", "limine.c"])
                .output()
        } else {
            Command::new("/usr/bin/make")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .current_dir(&src_root)
                .output()
        };
        match build_res {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                return failed_helper_outcome(
                    HelperVerb::InstallLocalDeb,
                    format!(
                        "Failed to build Limine host CLI (ensure gcc/build-essential is installed): {}",
                        err.trim()
                    ),
                    Vec::new(),
                );
            }
            Err(err) => {
                return failed_helper_outcome(
                    HelperVerb::InstallLocalDeb,
                    format!(
                        "Could not run C compiler to build Limine host CLI (install gcc / build-essential): {err}"
                    ),
                    Vec::new(),
                );
            }
        }
    }

    on_progress(format!(
        "Packaging isolated {LIMINE_BIN_PACKAGE_NAME} {LIMINE_PINNED_VERSION} .deb under /opt/norse-apps/limine/..."
    ));
    let out_dir = staging_dir.join("out");
    let built = match build_norse_limine_bin_deb(runner, &src_root, LIMINE_PINNED_VERSION, &out_dir)
    {
        Ok(b) => b,
        Err(err) => return failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
    };

    on_progress(format!(
        "Installing {LIMINE_BIN_PACKAGE_NAME} {LIMINE_PINNED_VERSION} via privileged helper..."
    ));
    let req = HelperRequest::InstallLocalDeb {
        deb_path: built.path,
        sha256: built.sha256,
        allow_mixed_archives: false,
    };
    run_helper_sync(runner, &req, respect_gate)
}

// ------------------------------------------------------------------ Background ActionRunner

/// Background task request dispatched by [`ActionRunner`].
#[derive(Clone, Debug)]
pub enum ActionRequest {
    /// Privileged helper request (`pkexec /usr/libexec/debian-update-helper <argv>`).
    Helper(HelperRequest),
    /// Unprivileged read-only `apt-cache search -- <query>`.
    AptSearch { query: String },
    /// Unprivileged `flatpak search` via [`debian_update_core::flatpak::search`].
    FlatpakSearch { query: String },
    /// Unprivileged `flatpak install --system` via [`debian_update_core::flatpak::install_system`].
    FlatpakInstall { app_id: String },
    /// Unprivileged `flatpak uninstall --system` via [`debian_update_core::flatpak::uninstall_system`].
    FlatpakUninstall { app_id: String },
    /// Unprivileged `flatpak update --system` via [`debian_update_core::flatpak::update_system`].
    FlatpakUpdateAll,
    /// Unprivileged user tweak drop-in write (`$HOME/.config/...`).
    ApplyUserTweak { home: PathBuf, id: TweakId },
    /// Unprivileged user tweak drop-in removal (`$HOME/.config/...`).
    RevertUserTweak { home: PathBuf, id: TweakId },
    /// Allowlisted unprivileged `systemctl --user restart ...`.
    DoctorUserFix { finding_id: String },
    /// Read-only `systemctl status --no-pager -- <unit>`.
    InspectServiceUnit { unit: String },
    /// Unprivileged AppImage install into `~/Applications`.
    AppImageInstall { home: PathBuf, source: PathBuf },
    /// Unprivileged AppImage rollback to `.prev`.
    AppImageRollback { app: DiscoveredAppImage },
    /// Non-destructive AppImage adoption (`takeover_external_manager` / `install_appimage`).
    AppImageAdopt {
        home: PathBuf,
        app: DiscoveredAppImage,
    },
    /// HTTPS AppImage update metadata check via [`appimage::check_appimage_update`].
    AppImageCheckUpdates { apps: Vec<DiscoveredAppImage> },
    /// Unprivileged curated GitHub AppImage install/update (e.g. Norse Vecpixel).
    InstallCuratedAppImage { home: PathBuf, id: String },
    /// Unprivileged curated AppImage removal.
    RemoveCuratedAppImage { home: PathBuf, desktop_id: String },
    /// Unprivileged `$HOME/.config` Hyprland + Noctalia v5 deployment with `.bak`.
    DeployHyprlandConfig { home: PathBuf, gpu: GpuProfile },
    /// Deploy a user-space curated app config (`mangohud`, `gamemode`) under `$HOME/.config`.
    DeployCuratedAppConfig { home: PathBuf, app_id: String },
    /// 1-flow Hyprland APT session install + unprivileged Noctalia v5 chroot `.deb` build + `install-local-deb`.
    InstallHyprlandNoctalia {
        hyprland_packages: Vec<String>,
        noctalia_version: String,
        need_noctalia_build: bool,
    },
    /// Minimal Debian Hyprland barebones APT install (strictly without Noctalia).
    InstallHyprlandBarebones { packages: Vec<String> },
    /// 1-click unprivileged LACT GitHub Debian `.deb` download + SHA-256 verified `install-local-deb`.
    InstallCuratedLact,
    /// On-demand authenticated Limine BLAKE2b-512 hash & EFI enrollment check (`limine-check-hash`).
    CheckLimineBlake2b,
    /// Stages Zone 1 config (and optional wallpaper) with SHA-256 and runs `limine-apply-config`.
    ApplyLimineConfig {
        config: debian_update_core::limine::LimineZone1Config,
        local_wallpaper_path: Option<String>,
    },
    /// On-demand `systemd-boot` ESP, `loader.conf`, and signature check (`sdboot-check`).
    CheckSdboot,
    /// Stages `SdBootConfig` with SHA-256 and runs `sdboot-apply-config`.
    ApplySdbootConfig {
        config: debian_update_core::sdboot::SdBootConfig,
    },
    /// On-demand `rEFInd` ESP, Btrfs driver, EAC hygiene, and signature check (`refind-check`).
    CheckRefind,
    /// Stages `RefindConfig` with SHA-256 and runs `refind-apply-config`.
    ApplyRefindConfig {
        config: debian_update_core::refind::RefindConfig,
    },
    /// 1-click unprivileged download, SHA-256 check, unenrolled EFI check, `.deb` build, and install
    /// of isolated `norse-limine-bin` under `/opt/norse-apps/limine/`.
    InstallLimineBinary,
    /// 1-click unprivileged official native Epic Games Launcher `.deb` download + metadata/SHA-256 verified `install-local-deb`.
    InstallEpicGamesLauncher,
    /// 1-click unprivileged CachyOS MangoHud (64-bit + 32-bit) repackaged `.deb` install.
    InstallCachyosMangohud { cpu_level: CpuLevel },
    /// 1-click SCX Schedulers install (Debian APT `scx` or unprivileged CachyOS `scx-scheds` repackaged `.deb`).
    InstallCuratedScx { cpu_level: CpuLevel },
    /// 1-click Ananicy-Cpp (APT) + unprivileged CachyOS `cachyos-ananicy-rules` repackaged `.deb` install.
    InstallCuratedAnanicy { cpu_level: CpuLevel },
    /// 1-click GPG+SHA-256 verified CachyOS curated gaming/utility app repackaged into a local `.deb`.
    InstallCachyosCuratedApp {
        app: CachyosCuratedApp,
        cpu_level: CpuLevel,
    },
    /// Read-only live GitHub release check for the latest Noctalia v5 release.
    CheckNoctaliaLatest,
    /// Passive live CachyOS `.db` mirror availability query via [`cachyos_mirror`].
    CheckCachyOsMirror {
        cpu_level: CpuLevel,
        track: CachyOsTrack,
    },
    /// 1-click unprivileged CachyOS kernel `.deb` bundle staging + `pkexec apply-cachyos-bundle`.
    StageAndApplyCachyOsKernel {
        cpu_level: CpuLevel,
        track: CachyOsTrack,
    },
    /// 1-click unprivileged NVIDIA `.deb` bundle staging + `pkexec apply-cachyos-bundle`.
    StageAndApplyNvidiaBundle {
        cpu_level: CpuLevel,
        gpus: Vec<PciNvidiaGpu>,
        installed_kernels: Vec<KernelRelease>,
        include_i386: bool,
        allow_legacy_470xx: bool,
    },
    /// Unified single-operation "Update now": runs APT + Flatpak + any installed CachyOS kernel /
    /// CachyOS NVIDIA Master + installed curated Noctalia updates in one coordinated run, using
    /// RustGuard `--defer-nvidia-dkms` whenever APT upgrades a Debian kernel alongside CachyOS NVIDIA.
    RunUnifiedUpdate {
        fingerprint_hex: String,
        include_flatpak: bool,
        include_snap: bool,
        full_upgrade: bool,
        apt_has_updates: bool,
        apt_upgrades_debian_kernel: bool,
        cpu_level: Option<CpuLevel>,
        cachyos_kernel_track: Option<CachyOsTrack>,
        update_cachyos_nvidia: bool,
        gpus: Vec<PciNvidiaGpu>,
        installed_kernels: Vec<KernelRelease>,
        include_i386: bool,
        noctalia_update_version: Option<String>,
        curated_app_updates: Vec<CuratedAppUpdateInfo>,
        update_limine_binary: bool,
        limine_deployed: bool,
        sdboot_deployed: bool,
        /// Optional RustGuard-verified `(order_digest, safe_held_pkgs)` order to apply atomically
        /// via `HelperRequest::InstallHeldSafe { with_upgrade: true, .. }` instead of plain `ApplyPlan`.
        safe_held_order: Option<(String, Vec<String>)>,
        /// Explicit user consent to pass `--allow-mixed-archives` on mixed-suite APT hosts.
        allow_mixed_archives: bool,
    },
    /// Runs ONE joint fresh RustGuard zero-removal simulation combining the baseline safe upgrade
    /// with `Verdict::CanInstallNow` held-back candidates to mint a digest-locked `UpdateOrder`.
    PrepareUpdateOrder {
        baseline_sim: Box<debian_update_core::apt::Simulation>,
        held_judgements: Vec<debian_update_core::held::Judgement>,
        auto_include_safe_held: bool,
    },
    /// Plans and installs a single `Verdict::CanInstallNow` held-back package via the 48th Polkit
    /// verb `install-held-safe` (`removals == 0` locked).
    PlanAndInstallHeldSafe {
        package: String,
        allow_mixed_archives: bool,
    },
    /// Probes CachyOS and Arch `multilib` mirrors in parallel, filters stale (>24h) mirrors,
    /// and returns ranked lists ordered fastest-first.
    RankMirrors { cpu_level: CpuLevel },
    /// Triggers a clean desktop session reboot via `/usr/bin/systemctl reboot` after user confirmation.
    RebootSystem,
    /// Runs unprivileged read-only CUPS + Avahi/USB printer discovery + IPP/SNMP telemetry.
    ScanPrinters,
    /// Probes read-only IPP/SNMP telemetry, lifetime page count, and completed-job timestamps
    /// for currently configured CUPS printers without running mDNS discovery.
    ProbePrintersTelemetry(Vec<debian_update_core::printers::ConfiguredPrinter>),
    /// Executes an unprivileged printer maintenance task (Epson ESC/P2 over TCP:9100, DeviceCMYK
    /// purge page via CUPS, CUPS `#CUPS-COMMAND`, or HPLIP) and logs it to local history.
    RunPrinterMaintenance {
        printer_name: String,
        printer_key: String,
        lan_ipv4: Option<String>,
        kind: PrinterMaintenanceKind,
    },
    /// Opens a validated local-network Embedded Web Server URL via `xdg-open`.
    OpenPrinterWebPanel(String),
    /// Discovers SANE/AirScan scanners and queries each scanner's supported options.
    DiscoverScanners,
    /// Captures one lossless page via `scanimage --format=png`.
    ScanDocumentPage {
        device_id: String,
        caps: ScannerCapabilities,
        mode: ScanColorMode,
        dpi: u32,
        source: ScanSource,
    },
    /// Exports one or more scanned pages to PNG, JPEG, or multi-page PDF.
    SaveScannedDocument {
        pages: Vec<ScanImage>,
        format: ScanFormat,
        dest_path: PathBuf,
    },
    /// Checks GitHub Releases for a newer DebianUpdate release (honoring 6h cache unless `force`).
    CheckSelfUpdate { force: bool },
    /// Downloads & SHA-256 verifies a DebianUpdate `.deb` unprivileged, then installs it via
    /// `HelperRequest::InstallLocalDeb`.
    InstallSelfUpdate(SelfUpdateRelease),
}

/// Maintenance operation dispatched from the Printers -> Maintenance tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrinterMaintenanceKind {
    EpsonNozzleCheck,
    EpsonHeadClean(HeadCleanChannel),
    CmykPurge { channels: PurgeChannels, copies: u8 },
    CupsClean,
    CupsSelfTest,
    HplipClean,
    HplipAlign,
    HplipTestPage,
}

impl PrinterMaintenanceKind {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::EpsonNozzleCheck => "Nozzle check".to_owned(),
            Self::EpsonHeadClean(ch) => format!("Head cleaning ({})", ch.label()),
            Self::CmykPurge { channels, copies } => {
                format!("CMYK ink purge ({}, {copies}p)", channels.short_label())
            }
            Self::CupsClean => "CUPS head clean".to_owned(),
            Self::CupsSelfTest => "Printer self-test".to_owned(),
            Self::HplipClean => "HPLIP head clean".to_owned(),
            Self::HplipAlign => "HPLIP alignment".to_owned(),
            Self::HplipTestPage => "HPLIP test page".to_owned(),
        }
    }
}

/// Asynchronous event emitted by [`ActionRunner`] back to the UI thread.
#[derive(Clone, Debug)]
pub enum ActionEvent {
    /// Live JSONL progress event streamed from `/usr/libexec/debian-update-helper`.
    HelperProgress(Event),
    /// Non-terminal informational progress toast emitted during multi-stage background flows.
    ProgressToast(String),
    /// Non-terminal centered modal progress update for kernel/NVIDIA/EAC bundle installs.
    ModalProgress {
        title: String,
        step: String,
        percent: u8,
        soft_ceiling: u8,
    },
    /// Non-terminal unified multi-stage progress update for `UpdatesView::Progress`.
    UnifiedStageUpdate {
        phase: Phase,
        label: String,
        detail: Option<String>,
        percent: u8,
        soft_ceiling: Option<u8>,
    },
    /// Terminal event when a privileged helper or staged bundle request finishes.
    HelperFinished(HelperRunOutcome),
    /// Terminal event when the 1-flow Hyprland + Noctalia v5 install/build finishes.
    HyprlandNoctaliaFinished(HelperRunOutcome),
    /// Terminal event when curated LACT finishes installing (allows AMD GPU overclocking auto-hook).
    LactInstalled(HelperRunOutcome),
    /// Terminal event for on-demand Limine BLAKE2b hash verification (`limine-check-hash`).
    LimineHashChecked {
        cancelled: bool,
        ok: bool,
        detail: String,
    },
    /// Terminal event for on-demand `systemd-boot` ESP & signature check (`sdboot-check`).
    SdbootChecked {
        cancelled: bool,
        ok: bool,
        detail: String,
    },
    /// Terminal event for on-demand `rEFInd` ESP, Btrfs driver, EAC hygiene, & signature check (`refind-check`).
    RefindChecked {
        cancelled: bool,
        ok: bool,
        detail: String,
    },
    /// Terminal event for background CUPS + Avahi/USB printer discovery scan.
    PrintersScanned(Box<debian_update_core::printers::PrintersReport>),
    /// Terminal event for background IPP/SNMP printer telemetry & completed-job history refresh.
    PrintersTelemetryUpdated {
        telemetry: BTreeMap<String, PrinterTelemetry>,
        log: Vec<MaintenanceLogEntry>,
    },
    /// Non-terminal progress update while a printer maintenance cycle (e.g. Epson head clean) runs.
    PrinterMaintProgress {
        printer_name: String,
        message: String,
        percent: u8,
    },
    /// Terminal event when a printer maintenance operation finishes.
    PrinterMaintFinished {
        printer_name: String,
        action_label: String,
        result: Result<String, String>,
        log: Option<Vec<MaintenanceLogEntry>>,
    },
    /// Terminal event for SANE/AirScan scanner discovery + option probing.
    ScannersDiscovered(Result<Vec<(DiscoveredScanner, ScannerCapabilities)>, String>),
    /// Terminal event for single-page document scan capture.
    ScanPageFinished(Result<ScanImage, String>),
    /// Terminal event for saving scanned pages to PDF / JPEG / PNG.
    ScanSaveFinished(Result<Vec<PathBuf>, String>),
    /// Terminal event for APT catalog search.
    AptSearchResults {
        query: String,
        hits: Result<Vec<AptSearchHit>, String>,
    },
    /// Terminal event for Flatpak search.
    FlatpakSearchResults {
        query: String,
        hits: Result<Vec<FlatpakSearchHit>, String>,
    },
    /// Terminal event for Flatpak install or update.
    FlatpakOpFinished {
        label: String,
        result: Result<String, String>,
    },
    /// Terminal event for user tweak apply/revert.
    UserTweakFinished {
        id: TweakId,
        applied: bool,
        result: Result<tweaks::TweakStatus, String>,
    },
    /// Terminal event for allowlisted user Doctor fix.
    DoctorUserFixFinished {
        finding_id: String,
        result: Result<String, String>,
    },
    /// Terminal event for read-only service status inspection.
    ServiceInspected {
        unit: String,
        result: Result<String, String>,
    },
    /// Terminal event for AppImage install/rollback/adopt/check-updates.
    AppImageOpFinished {
        label: String,
        result: Result<String, String>,
    },
    /// Terminal event for Hyprland + Noctalia user config deploy.
    HyprlandConfigDeployed { result: Result<String, String> },
    /// Terminal event for live Noctalia v5 GitHub latest-release check.
    NoctaliaLatestChecked {
        result: Result<NoctaliaReleaseInfo, String>,
    },
    /// Terminal event for live CachyOS `.db` mirror probe.
    CachyOsMirrorChecked {
        result: Result<CachyOsMirrorStatus, String>,
    },
    /// Terminal event for parallel freshness-checked CachyOS + Arch `multilib` mirror ranking.
    MirrorsRanked {
        cachyos: MirrorRankReport,
        arch_multilib: MirrorRankReport,
        ranked_at_unix: u64,
    },
    /// Terminal event when a user-confirmed system reboot request completes or fails.
    RebootResult(Result<(), String>),
    /// Terminal event for DebianUpdate self-update release check.
    SelfUpdateChecked {
        force: bool,
        result: Result<Option<SelfUpdateRelease>, String>,
    },
    /// Terminal event for 1-click verified DebianUpdate self-upgrade via `InstallLocalDeb`.
    SelfUpdateInstalled {
        version: String,
        outcome: HelperRunOutcome,
    },
    /// Terminal event delivering a RustGuard digest-locked `UpdateOrder` for the 2.5 s window.
    UpdateOrderPrepared(Box<debian_update_core::update_order::UpdateOrder>),
}

impl ActionEvent {
    /// Returns `true` if this event concludes one submitted [`ActionRequest`].
    pub fn is_terminal(&self) -> bool {
        !matches!(
            self,
            ActionEvent::HelperProgress(_)
                | ActionEvent::ProgressToast(_)
                | ActionEvent::ModalProgress { .. }
                | ActionEvent::UnifiedStageUpdate { .. }
        )
    }
}

/// Contiguous `[lo, hi]` percentage slices across `0..=99` for active stages in `RunUnifiedUpdate`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct UnifiedStageRanges {
    pub step1_apt: Option<(u8, u8)>,
    pub step2_cachyos: Option<(u8, u8)>,
    pub step3_noctalia: Option<(u8, u8)>,
    pub step3b_curated: Option<(u8, u8)>,
    pub step4_5_bootloader: Option<(u8, u8)>,
}

/// Computes contiguous `[lo, hi]` percentage ranges across `0..=99` weighted across active stages:
/// Step 1 (50), Step 2 (25), Step 3 (25), Step 3b (10), Step 4/5 (10).
pub(crate) fn compute_unified_stage_ranges(
    has_step1_apt: bool,
    has_step2_cachyos: bool,
    has_step3_noctalia: bool,
    has_step3b_curated: bool,
    has_step4_5_bootloader: bool,
) -> UnifiedStageRanges {
    let active = [
        has_step1_apt.then_some(50u32),
        has_step2_cachyos.then_some(25u32),
        has_step3_noctalia.then_some(25u32),
        has_step3b_curated.then_some(10u32),
        has_step4_5_bootloader.then_some(10u32),
    ];
    let total_weight: u32 = active.iter().flatten().sum();
    if total_weight == 0 {
        return UnifiedStageRanges::default();
    }
    let active_count = active.iter().filter(|w| w.is_some()).count();
    let mut seen_active = 0usize;
    let mut cum_weight = 0u32;
    let mut next_lo = 0u8;
    let mut ranges = [None; 5];

    for (idx, maybe_w) in active.into_iter().enumerate() {
        let Some(w) = maybe_w else {
            continue;
        };
        seen_active += 1;
        cum_weight += w;
        let hi = if seen_active == active_count {
            99
        } else {
            ((cum_weight * 99) / total_weight).min(99) as u8
        };
        let lo = next_lo.min(hi);
        ranges[idx] = Some((lo, hi));
        next_lo = hi.min(99);
    }

    UnifiedStageRanges {
        step1_apt: ranges[0],
        step2_cachyos: ranges[1],
        step3_noctalia: ranges[2],
        step3b_curated: ranges[3],
        step4_5_bootloader: ranges[4],
    }
}

pub(crate) fn scale_stage_percent(range: (u8, u8), pct: u8) -> u8 {
    let (lo, hi) = range;
    let span = u16::from(hi.saturating_sub(lo));
    let clamped_pct = u16::from(pct.min(100));
    (u16::from(lo) + (clamped_pct * span) / 100).min(99) as u8
}

fn forward_scaled_stage_event(
    tx: &Sender<ActionEvent>,
    stage_range: (u8, u8),
    modal_phase: Phase,
    modal_label: &str,
    ev: ActionEvent,
) {
    match ev {
        ActionEvent::HelperProgress(progress_ev) => match progress_ev {
            Event::RunFinished(_) => {}
            Event::RunStarted if stage_range.0 > 0 => {}
            Event::Progress { phase, percent } => {
                let scaled = scale_stage_percent(stage_range, percent);
                let _ = tx.send(ActionEvent::HelperProgress(Event::Progress {
                    phase,
                    percent: scaled,
                }));
            }
            other => {
                let _ = tx.send(ActionEvent::HelperProgress(other));
            }
        },
        ActionEvent::ModalProgress {
            step,
            percent,
            soft_ceiling,
            ..
        } => {
            let scaled = scale_stage_percent(stage_range, percent);
            let scaled_ceiling = scale_stage_percent(stage_range, soft_ceiling.max(percent));
            let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                phase: modal_phase,
                label: modal_label.to_owned(),
                detail: Some(step),
                percent: scaled,
                soft_ceiling: Some(scaled_ceiling),
            });
        }
        other => {
            let _ = tx.send(other);
        }
    }
}

/// Runs a stage with a proxy [`Sender<ActionEvent>`] that linearly scales progress into
/// `stage_range`, forwards [`Event::DownloadSpeed`] untouched, drops intermediate
/// [`Event::RunFinished`], and converts [`ActionEvent::ModalProgress`] into
/// [`ActionEvent::UnifiedStageUpdate`].
fn run_stage_with_scaled_progress<F>(
    tx: &Sender<ActionEvent>,
    stage_range: (u8, u8),
    modal_phase: Phase,
    modal_label: &str,
    f: F,
) -> HelperRunOutcome
where
    F: FnOnce(&Sender<ActionEvent>) -> HelperRunOutcome,
{
    struct DropSender(Option<Sender<ActionEvent>>);
    impl Drop for DropSender {
        fn drop(&mut self) {
            let _ = self.0.take();
        }
    }

    let (proxy_tx, proxy_rx) = mpsc::channel::<ActionEvent>();
    let guard = DropSender(Some(proxy_tx));
    thread::scope(|s| {
        s.spawn(move || {
            while let Ok(ev) = proxy_rx.recv() {
                forward_scaled_stage_event(tx, stage_range, modal_phase, modal_label, ev);
            }
        });
        let outcome = match guard.0.as_ref() {
            Some(sender) => f(sender),
            None => HelperRunOutcome {
                verb: HelperVerb::ApplyPlan,
                exit: HelperExitKind::Failed {
                    code: None,
                    message: "Missing proxy progress channel.".to_owned(),
                },
                events: Vec::new(),
                stderr: "Missing proxy progress channel.".to_owned(),
            },
        };
        drop(guard);
        outcome
    })
}

/// Non-blocking background task dispatcher for `App`.
///
/// Spawns zero threads until [`Self::submit`] is called, keeping idle startup and rest frames
/// completely zero-cost.
pub struct ActionRunner {
    tx: Sender<ActionEvent>,
    rx: Receiver<ActionEvent>,
    in_flight: usize,
    active_pid: Arc<Mutex<Option<u32>>>,
    cancel_flag: Arc<AtomicBool>,
}

impl Default for ActionRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl ActionRunner {
    /// Creates an idle runner with zero background threads.
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            in_flight: 0,
            active_pid: Arc::new(Mutex::new(None)),
            cancel_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns `true` while one or more background actions are still running.
    pub fn is_busy(&self) -> bool {
        self.in_flight > 0
    }

    /// Requests cancellation of the currently running download/preparation step.
    /// Sends `SIGTERM` to the active child `pkexec` process if one is tracked.
    pub fn cancel_active(&self) -> bool {
        self.cancel_flag.store(true, Ordering::Relaxed);
        if let Ok(guard) = self.active_pid.lock()
            && let Some(pid) = *guard
        {
            let _ = Command::new("/usr/bin/kill")
                .args(["-TERM", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            return true;
        }
        false
    }

    /// Submits `req` onto a background worker thread without blocking the UI thread.
    pub fn submit(&mut self, req: ActionRequest) {
        let tx = self.tx.clone();
        let active_pid = Arc::clone(&self.active_pid);
        let cancel_flag = Arc::clone(&self.cancel_flag);
        cancel_flag.store(false, Ordering::Relaxed);
        self.in_flight = self.in_flight.saturating_add(1);
        let spawn = thread::Builder::new()
            .name("du-gui-action".to_owned())
            .spawn(move || execute_request(req, &tx, &active_pid, &cancel_flag));
        if let Err(err) = spawn {
            let _ = self.tx.send(ActionEvent::AppImageOpFinished {
                label: "Background worker".to_owned(),
                result: Err(format!("Could not spawn background worker thread: {err}")),
            });
        }
    }

    /// Drains all currently ready [`ActionEvent`]s without blocking.
    pub fn poll(&mut self) -> Vec<ActionEvent> {
        let mut drained = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            if ev.is_terminal() {
                self.in_flight = self.in_flight.saturating_sub(1);
            }
            drained.push(ev);
        }
        drained
    }
}

fn execute_request(
    req: ActionRequest,
    tx: &Sender<ActionEvent>,
    active_pid: &Arc<Mutex<Option<u32>>>,
    cancel_flag: &Arc<AtomicBool>,
) {
    let runner = SystemRunner;
    match req {
        ActionRequest::Helper(helper_req) => {
            let outcome = run_helper_streaming(&helper_req, tx, active_pid, cancel_flag);
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::AptSearch { query } => {
            let hits = run_apt_search(&runner, &query);
            let _ = tx.send(ActionEvent::AptSearchResults { query, hits });
        }
        ActionRequest::FlatpakSearch { query } => {
            let hits = run_flatpak_search(&runner, &query);
            let _ = tx.send(ActionEvent::FlatpakSearchResults { query, hits });
        }
        ActionRequest::FlatpakInstall { app_id } => {
            let result = run_flatpak_install(&runner, &app_id);
            let _ = tx.send(ActionEvent::FlatpakOpFinished {
                label: format!("Install {app_id}"),
                result,
            });
        }
        ActionRequest::FlatpakUninstall { app_id } => {
            let result = run_flatpak_uninstall(&runner, &app_id);
            let _ = tx.send(ActionEvent::FlatpakOpFinished {
                label: format!("Remove {app_id}"),
                result,
            });
        }
        ActionRequest::FlatpakUpdateAll => {
            let result = run_flatpak_update_all(&runner);
            let _ = tx.send(ActionEvent::FlatpakOpFinished {
                label: "Update Flatpaks".to_owned(),
                result,
            });
        }
        ActionRequest::ApplyUserTweak { home, id } => {
            let result = apply_user_tweak(&home, id);
            let _ = tx.send(ActionEvent::UserTweakFinished {
                id,
                applied: true,
                result,
            });
        }
        ActionRequest::RevertUserTweak { home, id } => {
            let result = revert_user_tweak(&home, id);
            let _ = tx.send(ActionEvent::UserTweakFinished {
                id,
                applied: false,
                result,
            });
        }
        ActionRequest::DoctorUserFix { finding_id } => {
            let result = run_user_doctor_fix(&runner, &finding_id);
            let _ = tx.send(ActionEvent::DoctorUserFixFinished { finding_id, result });
        }
        ActionRequest::InspectServiceUnit { unit } => {
            let result = run_inspect_service(&runner, &unit);
            let _ = tx.send(ActionEvent::ServiceInspected { unit, result });
        }
        ActionRequest::AppImageInstall { home, source } => {
            let result = install_appimage_from_path(&home, &source)
                .map(|dst| format!("Installed AppImage to {}", dst.display()));
            let _ = tx.send(ActionEvent::AppImageOpFinished {
                label: "Install AppImage".to_owned(),
                result,
            });
        }
        ActionRequest::AppImageRollback { app } => {
            let result = rollback_appimage(&app)
                .map(|dst| format!("Rolled back {} to previous version.", dst.display()));
            let _ = tx.send(ActionEvent::AppImageOpFinished {
                label: "Roll back AppImage".to_owned(),
                result,
            });
        }
        ActionRequest::AppImageAdopt { home, app } => {
            let result = adopt_appimage(&home, &app);
            let _ = tx.send(ActionEvent::AppImageOpFinished {
                label: "Take over AppImage".to_owned(),
                result,
            });
        }
        ActionRequest::AppImageCheckUpdates { apps } => {
            let result = check_appimage_updates(&runner, &apps);
            let _ = tx.send(ActionEvent::AppImageOpFinished {
                label: "Check AppImage updates".to_owned(),
                result,
            });
        }
        ActionRequest::InstallCuratedAppImage { home, id } => {
            let result = match id.as_str() {
                "norse-vecpixel" => install_norse_vecpixel(&runner, &home),
                other => Err(format!("Unknown curated AppImage id: {other}")),
            };
            let _ = tx.send(ActionEvent::AppImageOpFinished {
                label: format!("Install {id}"),
                result,
            });
        }
        ActionRequest::RemoveCuratedAppImage { home, desktop_id } => {
            let result = remove_curated_appimage(&home, &desktop_id);
            let _ = tx.send(ActionEvent::AppImageOpFinished {
                label: "Remove AppImage".to_owned(),
                result,
            });
        }
        ActionRequest::DeployHyprlandConfig { home, gpu } => {
            let result = deploy_hyprland_user_config(&home, &gpu);
            let _ = tx.send(ActionEvent::HyprlandConfigDeployed { result });
        }
        ActionRequest::DeployCuratedAppConfig { home, app_id } => {
            let result = deploy_curated_app_config(&home, &app_id);
            let _ = tx.send(ActionEvent::HyprlandConfigDeployed { result });
        }
        ActionRequest::InstallHyprlandNoctalia {
            hyprland_packages,
            noctalia_version,
            need_noctalia_build,
        } => {
            let modal_title = format!("Installing Hyprland + Noctalia v{noctalia_version}");
            let _ = tx.send(ActionEvent::ModalProgress {
                title: modal_title,
                step: "Preparing Hyprland + Noctalia setup...".to_owned(),
                percent: 5,
                soft_ceiling: 15,
            });
            let builder_script = find_noctalia_builder_script();
            let outcome = match create_private_temp_staging("noctalia-build") {
                Ok(staging) => {
                    let mut progress = |msg: String| {
                        let _ = tx.send(ActionEvent::ProgressToast(msg));
                    };
                    let res = install_hyprland_and_noctalia_with_progress(
                        &runner,
                        &hyprland_packages,
                        &noctalia_version,
                        need_noctalia_build,
                        builder_script.as_deref(),
                        &staging,
                        true,
                        Some(tx),
                        true,
                        &mut progress,
                    );
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => HelperRunOutcome {
                    verb: HelperVerb::InstallLocalDeb,
                    exit: HelperExitKind::Failed {
                        code: None,
                        message: err.clone(),
                    },
                    events: Vec::new(),
                    stderr: err,
                },
            };
            let _ = tx.send(ActionEvent::HyprlandNoctaliaFinished(outcome));
        }
        ActionRequest::InstallHyprlandBarebones { packages } => {
            let outcome = match validate_hyprland_barebones_packages(&packages) {
                Ok(()) => {
                    let _ = tx.send(ActionEvent::ProgressToast(format!(
                        "Installing {} minimal Debian Hyprland package(s) via APT...",
                        packages.len()
                    )));
                    let helper_req = HelperRequest::Install {
                        packages,
                        allow_mixed_archives: false,
                    };
                    run_helper_streaming(&helper_req, tx, active_pid, cancel_flag)
                }
                Err(err) => failed_helper_outcome(HelperVerb::Install, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::InstallCuratedLact => {
            let outcome = match create_private_temp_staging("curated-lact") {
                Ok(staging) => {
                    let mut progress = |msg: String| {
                        let _ = tx.send(ActionEvent::ProgressToast(msg));
                    };
                    let res = install_curated_lact_sync(&runner, &staging, true, &mut progress);
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::LactInstalled(outcome));
        }
        ActionRequest::CheckLimineBlake2b => {
            let root = SysRoot::real();
            let probe_policy = debian_update_core::readonly_probes::load_from_root(&root);
            let probe_ready = probe_policy
                .is_enabled(debian_update_core::readonly_probes::ProbeCategory::BootloaderEsp)
                && root
                    .path(debian_update_core::readonly_probes::PROBE_BIN)
                    .is_file()
                && root
                    .path(debian_update_core::readonly_probes::POLKIT_RULES_PATH)
                    .is_file();

            if probe_ready {
                let cmd = Cmd::parsed(PKEXEC_BIN)
                    .args([
                        debian_update_core::readonly_probes::PROBE_BIN,
                        debian_update_core::readonly_probes::ProbeCategory::BootloaderEsp.as_str(),
                    ])
                    .timeout(Duration::from_secs(10));
                if let Ok(out) = runner.run(&cmd)
                    && out.success()
                    && !out.timed_out
                    && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                {
                    let ok = val
                        .get("blake2b_ok")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let detail = val
                        .get("blake2b_detail")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(if ok {
                            "All Limine assets and EFI enrollment match BLAKE2b-512."
                        } else {
                            "Limine BLAKE2b integrity check failed."
                        })
                        .to_owned();
                    let _ = tx.send(ActionEvent::LimineHashChecked {
                        cancelled: false,
                        ok,
                        detail,
                    });
                    return;
                }
            }

            let outcome = run_helper_sync(&runner, &HelperRequest::LimineCheckHash, true);
            let ev = match outcome.exit {
                HelperExitKind::Succeeded => ActionEvent::LimineHashChecked {
                    cancelled: false,
                    ok: true,
                    detail: "All Limine assets and EFI enrollment match BLAKE2b-512.".to_owned(),
                },
                HelperExitKind::PolkitDismissed => ActionEvent::LimineHashChecked {
                    cancelled: true,
                    ok: false,
                    detail: String::new(),
                },
                HelperExitKind::GateClosed(msg) => ActionEvent::LimineHashChecked {
                    cancelled: false,
                    ok: false,
                    detail: msg,
                },
                HelperExitKind::Failed { message, .. } => ActionEvent::LimineHashChecked {
                    cancelled: false,
                    ok: false,
                    detail: message,
                },
            };
            let _ = tx.send(ev);
        }
        ActionRequest::ApplyLimineConfig {
            config,
            local_wallpaper_path,
        } => {
            let outcome = match create_private_temp_staging("limine-config") {
                Ok(staging) => {
                    let cfg_path = staging.join("norse-limine.conf");
                    let res = match fs::write(&cfg_path, config.serialize_kv().as_bytes())
                        .map_err(|e| format!("Failed to stage Limine config: {e}"))
                        .and_then(|()| {
                            debbuild::sha256_file(&cfg_path, 64 * 1024)
                                .map(|(sha, _)| sha)
                                .map_err(|e| format!("Failed to hash staged Limine config: {e}"))
                        }) {
                        Ok(config_sha256) => {
                            let wp_staged: Result<(Option<PathBuf>, Option<String>), String> =
                                match local_wallpaper_path
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    Some(raw_wp) => {
                                        let src = Path::new(raw_wp);
                                        let ext = src
                                            .extension()
                                            .and_then(|e| e.to_str())
                                            .map(str::to_ascii_lowercase)
                                            .filter(|e| {
                                                matches!(e.as_str(), "png" | "jpg" | "jpeg" | "bmp")
                                            })
                                            .unwrap_or_else(|| "png".to_owned());
                                        let dst = staging.join(format!("wallpaper.{ext}"));
                                        fs::copy(src, &dst)
                                            .map_err(|e| {
                                                format!("Failed to stage wallpaper '{raw_wp}': {e}")
                                            })
                                            .and_then(|_| {
                                                debbuild::sha256_file(&dst, 16 * 1024 * 1024)
                                                    .map(|(sha, _)| (Some(dst), Some(sha)))
                                                    .map_err(|e| {
                                                        format!(
                                                            "Failed to hash staged wallpaper: {e}"
                                                        )
                                                    })
                                            })
                                    }
                                    None => Ok((None, None)),
                                };
                            match wp_staged {
                                Ok((wallpaper_path, wallpaper_sha256)) => {
                                    let req = HelperRequest::LimineApplyConfig {
                                        config_path: cfg_path,
                                        config_sha256,
                                        wallpaper_path,
                                        wallpaper_sha256,
                                    };
                                    run_helper_streaming(&req, tx, active_pid, cancel_flag)
                                }
                                Err(err) => failed_helper_outcome(
                                    HelperVerb::LimineApplyConfig,
                                    err,
                                    Vec::new(),
                                ),
                            }
                        }
                        Err(err) => {
                            failed_helper_outcome(HelperVerb::LimineApplyConfig, err, Vec::new())
                        }
                    };
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::LimineApplyConfig, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::CheckSdboot => {
            let root = SysRoot::real();
            let probe_policy = debian_update_core::readonly_probes::load_from_root(&root);
            let probe_ready = probe_policy
                .is_enabled(debian_update_core::readonly_probes::ProbeCategory::BootloaderEsp)
                && root
                    .path(debian_update_core::readonly_probes::PROBE_BIN)
                    .is_file()
                && root
                    .path(debian_update_core::readonly_probes::POLKIT_RULES_PATH)
                    .is_file();

            if probe_ready {
                let cmd = Cmd::parsed(PKEXEC_BIN)
                    .args([
                        debian_update_core::readonly_probes::PROBE_BIN,
                        debian_update_core::readonly_probes::ProbeCategory::BootloaderEsp.as_str(),
                    ])
                    .timeout(Duration::from_secs(10));
                if let Ok(out) = runner.run(&cmd)
                    && out.success()
                    && !out.timed_out
                    && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                    && let Some(sd_obj) = val.get("sdboot").and_then(serde_json::Value::as_object)
                    && let Some(ok) = sd_obj.get("check_ok").and_then(serde_json::Value::as_bool)
                {
                    let detail = sd_obj
                        .get("check_detail")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(if ok {
                            "systemd-boot ESP assets, loader.conf, and signatures verified."
                        } else {
                            "systemd-boot ESP & signature verification failed."
                        })
                        .to_owned();
                    let _ = tx.send(ActionEvent::SdbootChecked {
                        cancelled: false,
                        ok,
                        detail,
                    });
                    return;
                }
            }

            let outcome = run_helper_sync(&runner, &HelperRequest::SdbootCheck, true);
            let ev = match outcome.exit {
                HelperExitKind::Succeeded => ActionEvent::SdbootChecked {
                    cancelled: false,
                    ok: true,
                    detail: "systemd-boot ESP assets, loader.conf, and signatures verified."
                        .to_owned(),
                },
                HelperExitKind::PolkitDismissed => ActionEvent::SdbootChecked {
                    cancelled: true,
                    ok: false,
                    detail: String::new(),
                },
                HelperExitKind::GateClosed(msg) => ActionEvent::SdbootChecked {
                    cancelled: false,
                    ok: false,
                    detail: msg,
                },
                HelperExitKind::Failed { message, .. } => ActionEvent::SdbootChecked {
                    cancelled: false,
                    ok: false,
                    detail: message,
                },
            };
            let _ = tx.send(ev);
        }
        ActionRequest::ApplySdbootConfig { config } => {
            let outcome = match create_private_temp_staging("sdboot-config") {
                Ok(staging) => {
                    let cfg_path = staging.join("norse-sdboot.conf");
                    let res = match fs::write(&cfg_path, config.serialize_kv().as_bytes())
                        .map_err(|e| format!("Failed to stage systemd-boot config: {e}"))
                        .and_then(|()| {
                            debbuild::sha256_file(&cfg_path, 64 * 1024)
                                .map(|(sha, _)| sha)
                                .map_err(|e| {
                                    format!("Failed to hash staged systemd-boot config: {e}")
                                })
                        }) {
                        Ok(config_sha256) => {
                            let req = HelperRequest::SdbootApplyConfig {
                                config_path: cfg_path,
                                config_sha256,
                            };
                            run_helper_streaming(&req, tx, active_pid, cancel_flag)
                        }
                        Err(err) => {
                            failed_helper_outcome(HelperVerb::SdbootApplyConfig, err, Vec::new())
                        }
                    };
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::SdbootApplyConfig, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::CheckRefind => {
            let root = SysRoot::real();
            let probe_policy = debian_update_core::readonly_probes::load_from_root(&root);
            let probe_ready = probe_policy
                .is_enabled(debian_update_core::readonly_probes::ProbeCategory::BootloaderEsp)
                && root
                    .path(debian_update_core::readonly_probes::PROBE_BIN)
                    .is_file()
                && root
                    .path(debian_update_core::readonly_probes::POLKIT_RULES_PATH)
                    .is_file();

            if probe_ready {
                let cmd = Cmd::parsed(PKEXEC_BIN)
                    .args([
                        debian_update_core::readonly_probes::PROBE_BIN,
                        debian_update_core::readonly_probes::ProbeCategory::BootloaderEsp.as_str(),
                    ])
                    .timeout(Duration::from_secs(10));
                if let Ok(out) = runner.run(&cmd)
                    && out.success()
                    && !out.timed_out
                    && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                    && let Some(rf_obj) = val.get("refind").and_then(serde_json::Value::as_object)
                    && let Some(ok) = rf_obj.get("check_ok").and_then(serde_json::Value::as_bool)
                {
                    let detail = rf_obj
                        .get("check_detail")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(if ok {
                            "All rEFInd ESP assets, Btrfs driver, EAC hygiene, and signatures verified."
                        } else {
                            "rEFInd ESP & signature verification failed."
                        })
                        .to_owned();
                    let _ = tx.send(ActionEvent::RefindChecked {
                        cancelled: false,
                        ok,
                        detail,
                    });
                    return;
                }
            }

            let outcome = run_helper_sync(&runner, &HelperRequest::RefindCheck, true);
            let ev = match outcome.exit {
                HelperExitKind::Succeeded => ActionEvent::RefindChecked {
                    cancelled: false,
                    ok: true,
                    detail:
                        "All rEFInd ESP assets, Btrfs driver, EAC hygiene, and signatures verified."
                            .to_owned(),
                },
                HelperExitKind::PolkitDismissed => ActionEvent::RefindChecked {
                    cancelled: true,
                    ok: false,
                    detail: String::new(),
                },
                HelperExitKind::GateClosed(msg) => ActionEvent::RefindChecked {
                    cancelled: false,
                    ok: false,
                    detail: msg,
                },
                HelperExitKind::Failed { message, .. } => ActionEvent::RefindChecked {
                    cancelled: false,
                    ok: false,
                    detail: message,
                },
            };
            let _ = tx.send(ev);
        }
        ActionRequest::ApplyRefindConfig { config } => {
            let outcome = match create_private_temp_staging("refind-config") {
                Ok(staging) => {
                    let cfg_path = staging.join("norse-refind.conf");
                    let res = match fs::write(&cfg_path, config.serialize_kv().as_bytes())
                        .map_err(|e| format!("Failed to stage rEFInd config: {e}"))
                        .and_then(|()| {
                            debbuild::sha256_file(&cfg_path, 64 * 1024)
                                .map(|(sha, _)| sha)
                                .map_err(|e| format!("Failed to hash staged rEFInd config: {e}"))
                        }) {
                        Ok(config_sha256) => {
                            let req = HelperRequest::RefindApplyConfig {
                                config_path: cfg_path,
                                config_sha256,
                            };
                            run_helper_streaming(&req, tx, active_pid, cancel_flag)
                        }
                        Err(err) => {
                            failed_helper_outcome(HelperVerb::RefindApplyConfig, err, Vec::new())
                        }
                    };
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::RefindApplyConfig, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::InstallEpicGamesLauncher => {
            let outcome = match create_private_temp_staging("curated-epic-games") {
                Ok(staging) => {
                    let mut progress = |msg: String| {
                        let _ = tx.send(ActionEvent::ProgressToast(msg));
                    };
                    let res =
                        install_curated_epic_games_sync(&runner, &staging, true, &mut progress);
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::InstallCachyosMangohud { cpu_level } => {
            let outcome = match create_private_temp_staging("curated-mangohud") {
                Ok(staging) => {
                    let mut progress = |msg: String| {
                        let _ = tx.send(ActionEvent::ProgressToast(msg));
                    };
                    let res = install_curated_mangohud_sync(
                        &runner,
                        cpu_level,
                        Path::new(DEFAULT_CACHYOS_KEYRING),
                        &staging,
                        true,
                        &mut progress,
                    );
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::InstallCuratedScx { cpu_level } => {
            let outcome = match create_private_temp_staging("curated-scx") {
                Ok(staging) => {
                    let mut progress = |msg: String| {
                        let _ = tx.send(ActionEvent::ProgressToast(msg));
                    };
                    let res = install_curated_scx_sync(
                        &runner,
                        cpu_level,
                        Path::new(DEFAULT_CACHYOS_KEYRING),
                        &staging,
                        true,
                        &mut progress,
                    );
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::InstallCuratedAnanicy { cpu_level } => {
            let outcome = match create_private_temp_staging("curated-ananicy") {
                Ok(staging) => {
                    let mut progress = |msg: String| {
                        let _ = tx.send(ActionEvent::ProgressToast(msg));
                    };
                    let res = install_curated_ananicy_sync(
                        &runner,
                        cpu_level,
                        Path::new(DEFAULT_CACHYOS_KEYRING),
                        &staging,
                        true,
                        &mut progress,
                    );
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::InstallCachyosCuratedApp { app, cpu_level } => {
            let outcome = match create_private_temp_staging(app.deb_name()) {
                Ok(staging) => {
                    let mut progress = |msg: String| {
                        let _ = tx.send(ActionEvent::ProgressToast(msg));
                    };
                    let res = install_curated_cachyos_app_sync(
                        &runner,
                        app,
                        cpu_level,
                        Path::new(DEFAULT_CACHYOS_KEYRING),
                        &staging,
                        true,
                        &mut progress,
                    );
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::CheckNoctaliaLatest => {
            let result = noctalia_sync::fetch_latest_noctalia_release().map_err(|e| e.to_string());
            let _ = tx.send(ActionEvent::NoctaliaLatestChecked { result });
        }
        ActionRequest::CheckCachyOsMirror { cpu_level, track } => {
            let result = probe_cachyos_mirror(&runner, cpu_level, track);
            let _ = tx.send(ActionEvent::CachyOsMirrorChecked { result });
        }
        ActionRequest::RankMirrors { cpu_level } => {
            let cachyos = cachyos_mirror::rank_cachyos_mirrors(&runner, cpu_level);
            let arch_multilib = cachyos_mirror::rank_arch_multilib_mirrors(&runner);
            let ranked_at_unix = cachyos::now_unix_secs();
            let _ = tx.send(ActionEvent::MirrorsRanked {
                cachyos,
                arch_multilib,
                ranked_at_unix,
            });
        }
        ActionRequest::StageAndApplyCachyOsKernel { cpu_level, track } => {
            let outcome = match create_private_temp_staging("cachyos-kernel") {
                Ok(staging) => {
                    let res = stage_and_apply_cachyos_kernel_with_progress(
                        &runner,
                        cpu_level,
                        track,
                        Path::new(DEFAULT_CACHYOS_KEYRING),
                        &staging,
                        true,
                        Some(&tx),
                        Some(&active_pid),
                        Some(&cancel_flag),
                    );
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => HelperRunOutcome {
                    verb: HelperVerb::ApplyCachyosBundle,
                    exit: HelperExitKind::Failed {
                        code: None,
                        message: err.clone(),
                    },
                    events: Vec::new(),
                    stderr: err,
                },
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::StageAndApplyNvidiaBundle {
            cpu_level,
            gpus,
            installed_kernels,
            include_i386,
            allow_legacy_470xx,
        } => {
            let outcome = match create_private_temp_staging("cachyos-nvidia") {
                Ok(staging) => {
                    let res = stage_and_apply_nvidia_bundle(
                        &runner,
                        cpu_level,
                        &gpus,
                        &installed_kernels,
                        include_i386,
                        allow_legacy_470xx,
                        Path::new(DEFAULT_CACHYOS_KEYRING),
                        &staging,
                        true,
                    );
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => HelperRunOutcome {
                    verb: HelperVerb::ApplyCachyosBundle,
                    exit: HelperExitKind::Failed {
                        code: None,
                        message: err.clone(),
                    },
                    events: Vec::new(),
                    stderr: err,
                },
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::InstallLimineBinary => {
            let outcome = match create_private_temp_staging("limine-bin") {
                Ok(staging) => {
                    let mut progress = |msg: String| {
                        let _ = tx.send(ActionEvent::ProgressToast(msg));
                    };
                    let res = install_limine_binary_sync(&runner, &staging, true, &mut progress);
                    let _ = fs::remove_dir_all(&staging);
                    res
                }
                Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
            };
            let _ = tx.send(ActionEvent::HelperFinished(outcome));
        }
        ActionRequest::RunUnifiedUpdate {
            fingerprint_hex,
            include_flatpak,
            include_snap,
            full_upgrade,
            apt_has_updates,
            apt_upgrades_debian_kernel,
            cpu_level,
            cachyos_kernel_track,
            update_cachyos_nvidia,
            gpus,
            installed_kernels,
            include_i386,
            noctalia_update_version,
            curated_app_updates,
            update_limine_binary,
            limine_deployed,
            sdboot_deployed,
            safe_held_order,
            allow_mixed_archives,
        } => {
            let will_apply_cachyos_nvidia =
                update_cachyos_nvidia || (cachyos_kernel_track.is_some() && !gpus.is_empty());
            let defer_nvidia_dkms = apt_upgrades_debian_kernel && will_apply_cachyos_nvidia;

            let has_step1 =
                apt_has_updates || safe_held_order.is_some() || include_flatpak || include_snap;
            let has_step2 =
                cpu_level.is_some() && (cachyos_kernel_track.is_some() || update_cachyos_nvidia);
            let has_step3 = noctalia_update_version.is_some();
            let has_step3b = !curated_app_updates.is_empty();
            let has_step4 = update_limine_binary;
            let has_step5 = sdboot_deployed && apt_has_updates;
            let has_step4_5 = has_step4 || has_step5;
            let ranges = compute_unified_stage_ranges(
                has_step1,
                has_step2,
                has_step3,
                has_step3b,
                has_step4_5,
            );

            let mut last_outcome: Option<HelperRunOutcome> = None;
            let mut completed_stages = 0usize;

            // Step 1: APT + Flatpak + Snap together in one privileged helper invocation via
            // `InstallHeldSafe { with_upgrade: true, .. }` when safe held-back packages were
            // locked in the RustGuard UpdateOrder, otherwise via `ApplyPlan`.
            if has_step1 {
                let r1 = ranges.step1_apt.unwrap_or((0, 99));
                let req = if let Some((order_digest, packages)) = safe_held_order {
                    HelperRequest::InstallHeldSafe {
                        order_digest,
                        with_upgrade: true,
                        packages,
                        allow_mixed_archives,
                        include_flatpak,
                        include_snap,
                    }
                } else {
                    HelperRequest::ApplyPlan {
                        fingerprint_hex,
                        include_flatpak,
                        include_snap,
                        defer_nvidia_dkms,
                        full_upgrade: if allow_mixed_archives {
                            false
                        } else {
                            full_upgrade
                        },
                        allow_mixed_archives,
                    }
                };
                let out = run_stage_with_scaled_progress(
                    tx,
                    r1,
                    Phase::Install,
                    "Installing system updates",
                    |proxy_tx| run_helper_streaming(&req, proxy_tx, active_pid, cancel_flag),
                );
                let ok = out.exit == HelperExitKind::Succeeded;
                last_outcome = Some(out);
                if !ok || cancel_flag.load(Ordering::Relaxed) {
                    if let Some(failed) = last_outcome {
                        let _ = tx.send(ActionEvent::HelperFinished(failed));
                    }
                    return;
                }
                completed_stages += 1;
            }

            // Step 2: CachyOS kernel + CachyOS NVIDIA Master in one atomic bundle (clears defer flag
            // and runs a single consolidated DKMS + MOK + initramfs pass for any Debian fallback).
            if let Some(level) = cpu_level {
                let r2 = ranges.step2_cachyos.unwrap_or((0, 99));
                if let Some(track) = cachyos_kernel_track {
                    let stage_label = format!("Updating CachyOS {} kernel", track.label());
                    let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                        phase: Phase::Install,
                        label: stage_label.clone(),
                        detail: Some("Staging CachyOS kernel and NVIDIA bundle...".to_owned()),
                        percent: scale_stage_percent(r2, 5),
                        soft_ceiling: Some(scale_stage_percent(r2, 15)),
                    });
                    let out = match create_private_temp_staging("unified-cachyos-kernel") {
                        Ok(staging) => {
                            let res = run_stage_with_scaled_progress(
                                tx,
                                r2,
                                Phase::Install,
                                &stage_label,
                                |proxy_tx| {
                                    stage_and_apply_cachyos_kernel_with_progress(
                                        &runner,
                                        level,
                                        track,
                                        Path::new(DEFAULT_CACHYOS_KEYRING),
                                        &staging,
                                        true,
                                        Some(proxy_tx),
                                        Some(&active_pid),
                                        Some(&cancel_flag),
                                    )
                                },
                            );
                            let _ = fs::remove_dir_all(&staging);
                            res
                        }
                        Err(err) => HelperRunOutcome {
                            verb: HelperVerb::ApplyCachyosBundle,
                            exit: HelperExitKind::Failed {
                                code: None,
                                message: err.clone(),
                            },
                            events: Vec::new(),
                            stderr: err,
                        },
                    };
                    let ok = out.exit == HelperExitKind::Succeeded;
                    last_outcome = Some(out);
                    if !ok || cancel_flag.load(Ordering::Relaxed) {
                        if let Some(failed) = last_outcome {
                            let _ = tx.send(ActionEvent::HelperFinished(failed));
                        }
                        return;
                    }
                    completed_stages += 1;
                } else if update_cachyos_nvidia {
                    let stage_label = "Updating CachyOS NVIDIA driver".to_owned();
                    let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                        phase: Phase::Install,
                        label: stage_label.clone(),
                        detail: Some(
                            "Staging CachyOS NVIDIA Master driver bundle...".to_owned(),
                        ),
                        percent: scale_stage_percent(r2, 5),
                        soft_ceiling: Some(scale_stage_percent(r2, 15)),
                    });
                    let out = match create_private_temp_staging("unified-cachyos-nvidia") {
                        Ok(staging) => {
                            let res = run_stage_with_scaled_progress(
                                tx,
                                r2,
                                Phase::Install,
                                &stage_label,
                                |proxy_tx| {
                                    stage_and_apply_nvidia_bundle_with_progress(
                                        &runner,
                                        level,
                                        &gpus,
                                        &installed_kernels,
                                        include_i386,
                                        false,
                                        Path::new(DEFAULT_CACHYOS_KEYRING),
                                        &staging,
                                        true,
                                        Some(proxy_tx),
                                        Some(&active_pid),
                                        Some(&cancel_flag),
                                    )
                                },
                            );
                            let _ = fs::remove_dir_all(&staging);
                            res
                        }
                        Err(err) => HelperRunOutcome {
                            verb: HelperVerb::ApplyCachyosBundle,
                            exit: HelperExitKind::Failed {
                                code: None,
                                message: err.clone(),
                            },
                            events: Vec::new(),
                            stderr: err,
                        },
                    };
                    let ok = out.exit == HelperExitKind::Succeeded;
                    last_outcome = Some(out);
                    if !ok || cancel_flag.load(Ordering::Relaxed) {
                        if let Some(failed) = last_outcome {
                            let _ = tx.send(ActionEvent::HelperFinished(failed));
                        }
                        return;
                    }
                    completed_stages += 1;
                }
            }

            // Step 3: Curated Noctalia v5 update (if installed and newer release tag available).
            if let Some(noc_ver) = noctalia_update_version {
                let r3 = ranges.step3_noctalia.unwrap_or((0, 99));
                let stage_label = format!("Updating Noctalia shell v{noc_ver}");
                let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                    phase: Phase::Install,
                    label: stage_label.clone(),
                    detail: Some("Checking Noctalia v5 release package...".to_owned()),
                    percent: scale_stage_percent(r3, 5),
                    soft_ceiling: Some(scale_stage_percent(r3, 18)),
                });
                let builder_script = find_noctalia_builder_script();
                let out = match create_private_temp_staging("unified-noctalia") {
                    Ok(staging) => {
                        let res = run_stage_with_scaled_progress(
                            tx,
                            r3,
                            Phase::Install,
                            &stage_label,
                            |proxy_tx| {
                                install_hyprland_and_noctalia_with_progress(
                                    &runner,
                                    &[],
                                    &noc_ver,
                                    true,
                                    builder_script.as_deref(),
                                    &staging,
                                    true,
                                    Some(proxy_tx),
                                    true,
                                    &mut |_| {},
                                )
                            },
                        );
                        let _ = fs::remove_dir_all(&staging);
                        res
                    }
                    Err(err) => HelperRunOutcome {
                        verb: HelperVerb::InstallLocalDeb,
                        exit: HelperExitKind::Failed {
                            code: None,
                            message: err.clone(),
                        },
                        events: Vec::new(),
                        stderr: err,
                    },
                };
                let ok = out.exit == HelperExitKind::Succeeded;
                last_outcome = Some(out);
                if !ok || cancel_flag.load(Ordering::Relaxed) {
                    if let Some(failed) = last_outcome {
                        let _ = tx.send(ActionEvent::HelperFinished(failed));
                    }
                    return;
                }
                let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                    phase: Phase::Install,
                    label: stage_label,
                    detail: Some("Noctalia shell updated.".to_owned()),
                    percent: scale_stage_percent(r3, 100),
                    soft_ceiling: None,
                });
                completed_stages += 1;
            }

            // Step 3b: Auto-update installed GitHub-delivered curated apps (LACT, MangoHud bundle,
            // Heroic, Faugus Launcher, Lutris bundle).
            if !cancel_flag.load(Ordering::Relaxed)
                && let Ok(installed_pkgs) = dpkg::installed(&runner)
            {
                let mut installed_versions = BTreeMap::new();
                for pkg in installed_pkgs {
                    if pkg.is_installed() && pkg.arch != "i386" {
                        installed_versions.insert(pkg.name, pkg.version);
                    }
                }
                let curated_updates = probe_curated_github_updates(&installed_versions);
                let r3b = ranges.step3b_curated.unwrap_or((90, 99));
                if !curated_updates.is_empty() {
                    let stage_label = "Updating curated apps".to_owned();
                    let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                        phase: Phase::Install,
                        label: stage_label.clone(),
                        detail: Some(format!(
                            "Installing {} curated app update(s)...",
                            curated_updates.len()
                        )),
                        percent: scale_stage_percent(r3b, 5),
                        soft_ceiling: Some(scale_stage_percent(r3b, 25)),
                    });
                    let profile = DistroProfile::detect(&SysRoot::real());
                    let total_items = curated_updates.len().max(1);
                    let mut msg_count = 0usize;
                    let mut progress = |msg: String| {
                        msg_count += 1;
                        let local_pct =
                            ((msg_count * 85) / (total_items * 3).max(1)).clamp(10, 92) as u8;
                        let local_ceil = (local_pct + 18).min(95);
                        let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                            phase: Phase::Install,
                            label: stage_label.clone(),
                            detail: Some(msg),
                            percent: scale_stage_percent(r3b, local_pct),
                            soft_ceiling: Some(scale_stage_percent(r3b, local_ceil)),
                        });
                    };
                    if let Some(out) = upgrade_curated_github_apps_with_progress(
                        &runner,
                        &profile,
                        &curated_updates,
                        true,
                        Some(tx),
                        &mut progress,
                    ) {
                        let ok = out.exit == HelperExitKind::Succeeded;
                        last_outcome = Some(out);
                        if !ok || cancel_flag.load(Ordering::Relaxed) {
                            if let Some(failed) = last_outcome {
                                let _ = tx.send(ActionEvent::HelperFinished(failed));
                            }
                            return;
                        }
                        let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                            phase: Phase::Install,
                            label: stage_label,
                            detail: Some("Curated app updates installed.".to_owned()),
                            percent: scale_stage_percent(r3b, 100),
                            soft_ceiling: None,
                        });
                        completed_stages += 1;
                    }
                } else if let Some(planned_r3b) = ranges.step3b_curated {
                    let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                        phase: Phase::Install,
                        label: "Updating curated apps".to_owned(),
                        detail: None,
                        percent: scale_stage_percent(planned_r3b, 100),
                        soft_ceiling: None,
                    });
                }
            }

            let r45 = ranges.step4_5_bootloader.unwrap_or((90, 99));
            let (r4, r5) = if has_step4 && has_step5 {
                let mid = r45.0 + (r45.1.saturating_sub(r45.0)) / 2;
                ((r45.0, mid), (mid, r45.1))
            } else {
                (r45, r45)
            };

            // Step 4: Isolated Limine bootloader binary upgrade + automatic ESP reseal when deployed.
            if has_step4 && !cancel_flag.load(Ordering::Relaxed) {
                let (r4_bin, r4_seal) = if limine_deployed {
                    let mid = r4.0 + (r4.1.saturating_sub(r4.0)) / 2;
                    ((r4.0, mid), (mid, r4.1))
                } else {
                    (r4, r4)
                };
                let limine_label = format!("Updating Limine bootloader v{LIMINE_PINNED_VERSION}");
                let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                    phase: Phase::Install,
                    label: limine_label.clone(),
                    detail: Some("Downloading & verifying Limine binary archive...".to_owned()),
                    percent: scale_stage_percent(r4_bin, 10),
                    soft_ceiling: Some(scale_stage_percent(r4_bin, 35)),
                });
                let out = match create_private_temp_staging("unified-limine-bin") {
                    Ok(staging) => {
                        let mut step_idx = 0u8;
                        let mut progress = |msg: String| {
                            step_idx = step_idx.saturating_add(1);
                            let local_pct = (20u16 + u16::from(step_idx) * 20).min(90) as u8;
                            let local_ceil = (local_pct + 18).min(95);
                            let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                                phase: Phase::Install,
                                label: limine_label.clone(),
                                detail: Some(msg),
                                percent: scale_stage_percent(r4_bin, local_pct),
                                soft_ceiling: Some(scale_stage_percent(r4_bin, local_ceil)),
                            });
                        };
                        let res =
                            install_limine_binary_sync(&runner, &staging, true, &mut progress);
                        let _ = fs::remove_dir_all(&staging);
                        res
                    }
                    Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
                };
                let ok = out.exit == HelperExitKind::Succeeded;
                last_outcome = Some(out);
                if !ok || cancel_flag.load(Ordering::Relaxed) {
                    if let Some(failed) = last_outcome {
                        let _ = tx.send(ActionEvent::HelperFinished(failed));
                    }
                    return;
                }
                let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                    phase: Phase::Install,
                    label: limine_label,
                    detail: Some("Limine binary updated.".to_owned()),
                    percent: scale_stage_percent(r4_bin, 100),
                    soft_ceiling: None,
                });
                if limine_deployed && !cancel_flag.load(Ordering::Relaxed) {
                    let reseal_label = "Resealing Limine ESP hashes".to_owned();
                    let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                        phase: Phase::Install,
                        label: reseal_label.clone(),
                        detail: Some(
                            "Updating Limine EFI binary and BLAKE2b hashes on ESP...".to_owned(),
                        ),
                        percent: scale_stage_percent(r4_seal, 10),
                        soft_ceiling: Some(scale_stage_percent(r4_seal, 85)),
                    });
                    let commit_req = HelperRequest::LimineCommit {
                        kernel_version: None,
                    };
                    let commit_out = run_stage_with_scaled_progress(
                        tx,
                        r4_seal,
                        Phase::Install,
                        &reseal_label,
                        |proxy_tx| {
                            run_helper_streaming(&commit_req, proxy_tx, active_pid, cancel_flag)
                        },
                    );
                    let commit_ok = commit_out.exit == HelperExitKind::Succeeded;
                    last_outcome = Some(commit_out);
                    if !commit_ok || cancel_flag.load(Ordering::Relaxed) {
                        if let Some(failed) = last_outcome {
                            let _ = tx.send(ActionEvent::HelperFinished(failed));
                        }
                        return;
                    }
                    let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                        phase: Phase::Install,
                        label: reseal_label,
                        detail: Some("Limine ESP hashes resealed.".to_owned()),
                        percent: scale_stage_percent(r4_seal, 100),
                        soft_ceiling: None,
                    });
                }
                completed_stages += 1;
            }

            // Step 5: Sync unified systemd-boot Snapper entries & verify ESP after APT upgrades.
            if has_step5 && !cancel_flag.load(Ordering::Relaxed) {
                let sdboot_label = "Verifying systemd-boot ESP entries".to_owned();
                let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                    phase: Phase::Install,
                    label: sdboot_label.clone(),
                    detail: Some("Checking signed systemd-boot EFI and BLS entries...".to_owned()),
                    percent: scale_stage_percent(r5, 15),
                    soft_ceiling: Some(scale_stage_percent(r5, 85)),
                });
                let check_out = run_stage_with_scaled_progress(
                    tx,
                    r5,
                    Phase::Install,
                    &sdboot_label,
                    |proxy_tx| {
                        run_helper_streaming(
                            &HelperRequest::SdbootCheck,
                            proxy_tx,
                            active_pid,
                            cancel_flag,
                        )
                    },
                );
                if check_out.exit != HelperExitKind::Succeeded {
                    let _ = tx.send(ActionEvent::HelperFinished(check_out));
                    return;
                }
                let _ = tx.send(ActionEvent::UnifiedStageUpdate {
                    phase: Phase::Install,
                    label: sdboot_label,
                    detail: Some("systemd-boot ESP entries verified.".to_owned()),
                    percent: scale_stage_percent(r5, 100),
                    soft_ceiling: None,
                });
                completed_stages += 1;
            }

            let final_outcome = last_outcome.unwrap_or_else(|| HelperRunOutcome {
                verb: HelperVerb::ApplyPlan,
                exit: HelperExitKind::Succeeded,
                events: Vec::new(),
                stderr: String::new(),
            });
            if final_outcome.exit == HelperExitKind::Succeeded
                && !cancel_flag.load(Ordering::Relaxed)
            {
                let _ = tx.send(ActionEvent::HelperProgress(Event::RunFinished(Summary {
                    end: End::Completed,
                    done: completed_stages.max(1),
                    failed: 0,
                    skipped: 0,
                })));
            }
            let _ = tx.send(ActionEvent::HelperFinished(final_outcome));
        }
        ActionRequest::RebootSystem => {
            let cmd = Cmd::parsed(SYSTEMCTL_BIN)
                .arg("reboot")
                .timeout(SYSTEMCTL_TIMEOUT);
            let res = match runner.run(&cmd) {
                Ok(out) if out.success() => Ok(()),
                Ok(out) => {
                    let err = out.stderr_text();
                    let trimmed = err.trim();
                    Err(if trimmed.is_empty() {
                        "Could not trigger a system restart automatically. Save your work and restart from your desktop menu.".to_owned()
                    } else {
                        format!("Could not restart automatically: {trimmed}")
                    })
                }
                Err(err) => Err(format!("Could not run systemctl reboot: {err}")),
            };
            let _ = tx.send(ActionEvent::RebootResult(res));
        }
        ActionRequest::PrepareUpdateOrder {
            baseline_sim,
            held_judgements,
            auto_include_safe_held,
        } => {
            let distro_kind =
                debian_update_core::distro::DistroProfile::detect(&SysRoot::real()).kind;
            let held_pkgs = debian_update_core::apt::held(&runner).unwrap_or_default();
            let manual_pkgs = debian_update_core::apt::manual_packages(&runner).unwrap_or_default();
            let order = debian_update_core::update_order::plan_update_order(
                &runner,
                distro_kind,
                &baseline_sim,
                &held_judgements,
                &held_pkgs,
                &manual_pkgs,
                auto_include_safe_held,
            );
            let _ = tx.send(ActionEvent::UpdateOrderPrepared(Box::new(order)));
        }
        ActionRequest::PlanAndInstallHeldSafe {
            package,
            allow_mixed_archives,
        } => {
            if !is_helper_verb_open(HelperVerb::InstallHeldSafe, &live_gate_root()) {
                let msg = gate_closed_message(HelperVerb::InstallHeldSafe);
                let _ = tx.send(ActionEvent::HelperFinished(HelperRunOutcome {
                    verb: HelperVerb::InstallHeldSafe,
                    exit: HelperExitKind::GateClosed(msg.clone()),
                    events: Vec::new(),
                    stderr: msg,
                }));
                return;
            }
            let distro_kind =
                debian_update_core::distro::DistroProfile::detect(&SysRoot::real()).kind;
            let held_pkgs = debian_update_core::apt::held(&runner).unwrap_or_default();
            let manual_pkgs = debian_update_core::apt::manual_packages(&runner).unwrap_or_default();
            match debian_update_core::update_order::plan_install_held_safe_only(
                &runner,
                distro_kind,
                &[package],
                &held_pkgs,
                &manual_pkgs,
            ) {
                Ok(order) => {
                    let req = HelperRequest::InstallHeldSafe {
                        order_digest: order.expected_digest.as_str().to_owned(),
                        with_upgrade: false,
                        packages: order.safe_held_pkgs,
                        allow_mixed_archives,
                        include_flatpak: false,
                        include_snap: false,
                    };
                    let outcome = run_helper_streaming(&req, tx, active_pid, cancel_flag);
                    let _ = tx.send(ActionEvent::HelperFinished(outcome));
                }
                Err(abort) => {
                    let msg = abort.to_string();
                    let _ = tx.send(ActionEvent::HelperFinished(HelperRunOutcome {
                        verb: HelperVerb::InstallHeldSafe,
                        exit: HelperExitKind::Failed {
                            code: None,
                            message: msg.clone(),
                        },
                        events: Vec::new(),
                        stderr: msg,
                    }));
                }
            }
        }
        ActionRequest::ScanPrinters => {
            let root = SysRoot::real();
            let mut report = debian_update_core::printers::inspect(&root, &runner);
            let hist_path = printer_maint::default_history_path();
            let (telemetry, log) = printer_maint::probe_all_telemetry(
                &report.configured,
                &runner,
                hist_path.as_deref(),
            );
            report.telemetry = telemetry;
            report.maintenance_log = log;
            let _ = tx.send(ActionEvent::PrintersScanned(Box::new(report)));
        }
        ActionRequest::ProbePrintersTelemetry(configured) => {
            let hist_path = printer_maint::default_history_path();
            let (telemetry, log) =
                printer_maint::probe_all_telemetry(&configured, &runner, hist_path.as_deref());
            let _ = tx.send(ActionEvent::PrintersTelemetryUpdated { telemetry, log });
        }
        ActionRequest::RunPrinterMaintenance {
            printer_name,
            printer_key,
            lan_ipv4,
            kind,
        } => {
            run_printer_maintenance_task(
                &runner,
                &printer_name,
                &printer_key,
                lan_ipv4.as_deref(),
                kind,
                tx,
            );
        }
        ActionRequest::OpenPrinterWebPanel(url) => {
            if let Some(safe_url) = printer_maint::validate_local_ews_url(&url) {
                let _ = Command::new(printer_maint::XDG_OPEN_BIN)
                    .arg(&safe_url)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
        }
        ActionRequest::DiscoverScanners => {
            let res = scanner::discover_scanners(&runner).map(|list| {
                list.into_iter()
                    .map(|dev| {
                        let caps = scanner::query_scanner_capabilities(&runner, &dev.device_id);
                        (dev, caps)
                    })
                    .collect()
            });
            let _ = tx.send(ActionEvent::ScannersDiscovered(res));
        }
        ActionRequest::ScanDocumentPage {
            device_id,
            caps,
            mode,
            dpi,
            source,
        } => {
            let res =
                scanner::export::scan_single_page(&runner, &device_id, &caps, mode, dpi, source);
            let _ = tx.send(ActionEvent::ScanPageFinished(res));
        }
        ActionRequest::SaveScannedDocument {
            pages,
            format,
            dest_path,
        } => {
            let res = scanner::export::save_scanned_document(&pages, format, &dest_path, 88);
            let _ = tx.send(ActionEvent::ScanSaveFinished(res));
        }
        ActionRequest::CheckSelfUpdate { force } => {
            let cache_path = self_update::default_cache_path();
            let result = self_update::check_for_self_update_cached(
                &runner,
                cache_path.as_deref(),
                self_update::CURRENT_VERSION,
                force,
                SystemTime::now(),
                self_update::CACHE_TTL,
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(ActionEvent::SelfUpdateChecked { force, result });
        }
        ActionRequest::InstallSelfUpdate(release) => {
            let version = release.display_version.clone();
            let modal_title = format!("Updating DebianUpdate to {version}");
            let outcome = if !is_helper_verb_open(HelperVerb::InstallLocalDeb, &live_gate_root()) {
                let msg = format!(
                    "DebianUpdate {version} upgrade is ready, but privileged execution is currently in read-only mode ({}).",
                    gate_closed_message(HelperVerb::InstallLocalDeb)
                );
                HelperRunOutcome {
                    verb: HelperVerb::InstallLocalDeb,
                    exit: HelperExitKind::GateClosed(msg.clone()),
                    events: Vec::new(),
                    stderr: msg,
                }
            } else {
                let _ = tx.send(ActionEvent::ModalProgress {
                    title: modal_title.clone(),
                    step: format!("Downloading and verifying {}...", release.deb_asset_name),
                    percent: 15,
                    soft_ceiling: 55,
                });
                match create_private_temp_staging("self-update") {
                    Ok(staging) => {
                        let res = match self_update::stage_verified_self_update_deb(
                            &runner, &release, &staging,
                        ) {
                            Ok((deb_path, sha256)) => {
                                let _ = tx.send(ActionEvent::ModalProgress {
                                    title: modal_title,
                                    step: format!(
                                        "Installing verified DebianUpdate {version} package..."
                                    ),
                                    percent: 65,
                                    soft_ceiling: 96,
                                });
                                let req = HelperRequest::InstallLocalDeb {
                                    deb_path,
                                    sha256,
                                    allow_mixed_archives: false,
                                };
                                run_helper_streaming(&req, tx, active_pid, cancel_flag)
                            }
                            Err(err) => failed_helper_outcome(
                                HelperVerb::InstallLocalDeb,
                                err.to_string(),
                                Vec::new(),
                            ),
                        };
                        let _ = fs::remove_dir_all(&staging);
                        res
                    }
                    Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err, Vec::new()),
                }
            };
            let _ = tx.send(ActionEvent::SelfUpdateInstalled { version, outcome });
        }
    }
}

fn run_printer_maintenance_task(
    runner: &dyn CommandRunner,
    printer_name: &str,
    printer_key: &str,
    lan_ipv4: Option<&str>,
    kind: PrinterMaintenanceKind,
    tx: &Sender<ActionEvent>,
) {
    let action_label = kind.label();
    let parse_ip = || -> Result<std::net::Ipv4Addr, String> {
        let raw = lan_ipv4.ok_or_else(|| "printer has no private LAN IPv4 address".to_owned())?;
        raw.parse::<std::net::Ipv4Addr>()
            .map_err(|_| format!("invalid printer IPv4 address: {raw}"))
    };

    let result: Result<String, String> = match kind {
        PrinterMaintenanceKind::EpsonNozzleCheck => parse_ip().and_then(|ip| {
            let _ = tx.send(ActionEvent::PrinterMaintProgress {
                printer_name: printer_name.to_owned(),
                message: "Sending Epson ESC/P2 nozzle check (with automatic page eject)..."
                    .to_owned(),
                percent: 35,
            });
            let payload = printer_maint::build_epson_nozzle_check_bytes();
            printer_maint::send_raw_tcp_9100(ip, &payload)?;
            let _ = tx.send(ActionEvent::PrinterMaintProgress {
                printer_name: printer_name.to_owned(),
                message: "Nozzle check command sent; printer is printing the test pattern."
                    .to_owned(),
                percent: 100,
            });
            Ok("Nozzle check sent via ESC/P2 (port 9100).".to_owned())
        }),
        PrinterMaintenanceKind::EpsonHeadClean(channel) => parse_ip().and_then(|ip| {
            let _ = tx.send(ActionEvent::PrinterMaintProgress {
                printer_name: printer_name.to_owned(),
                message: format!("Starting Epson head cleaning ({})...", channel.label()),
                percent: 15,
            });
            let payload = printer_maint::build_epson_head_clean_bytes(channel);
            printer_maint::send_raw_tcp_9100(ip, &payload)?;
            thread::sleep(Duration::from_secs(3));

            let mut saw_cleaning = false;
            for step in 0u8..84 {
                if let Some(st) = printer_maint::poll_epson_live_status(ip) {
                    if st.is_cleaning() {
                        saw_cleaning = true;
                        let pct = 20u8.saturating_add((step.saturating_mul(2)).min(75));
                        let _ = tx.send(ActionEvent::PrinterMaintProgress {
                            printer_name: printer_name.to_owned(),
                            message:
                                "Cleaning printhead (SNMP 0x07 Cleaning) -- no paper is fed..."
                                    .to_owned(),
                            percent: pct,
                        });
                    } else if saw_cleaning && st == printer_maint::EpsonLiveStatus::Idle {
                        let _ = tx.send(ActionEvent::PrinterMaintProgress {
                            printer_name: printer_name.to_owned(),
                            message: "Printhead cleaning completed (Idle).".to_owned(),
                            percent: 100,
                        });
                        return Ok("Head cleaning completed (SNMP 0x04 Idle).".to_owned());
                    } else if st == printer_maint::EpsonLiveStatus::Error {
                        return Err("Printer reported an error status during cleaning.".to_owned());
                    } else if !saw_cleaning && step >= 4 {
                        break;
                    }
                } else {
                    break;
                }
                thread::sleep(Duration::from_millis(2500));
            }
            Ok(if saw_cleaning {
                "Head cleaning command ran; check the printer LEDs to confirm completion."
                    .to_owned()
            } else {
                "Head cleaning command sent via ESC/P2 (port 9100).".to_owned()
            })
        }),
        PrinterMaintenanceKind::CmykPurge { channels, copies } => {
            let _ = tx.send(ActionEvent::PrinterMaintProgress {
                printer_name: printer_name.to_owned(),
                message: format!(
                    "Generating DeviceCMYK purge PDF ({}, {copies} page(s))...",
                    channels.short_label()
                ),
                percent: 40,
            });
            printer_maint::submit_cmyk_purge_page(runner, printer_name, channels, copies).map(
                |job| {
                    if job.is_empty() {
                        format!(
                            "CMYK purge page ({}, {copies} page(s)) queued.",
                            channels.short_label()
                        )
                    } else {
                        format!("CMYK purge page queued ({job}).")
                    }
                },
            )
        }
        PrinterMaintenanceKind::CupsClean => {
            printer_maint::submit_cups_command(runner, printer_name, "Clean all")
        }
        PrinterMaintenanceKind::CupsSelfTest => {
            printer_maint::submit_cups_command(runner, printer_name, "PrintSelfTestPage")
        }
        PrinterMaintenanceKind::HplipClean => {
            run_hplip_cmd(runner, printer_name, printer_maint::HP_CLEAN_BIN)
        }
        PrinterMaintenanceKind::HplipAlign => {
            run_hplip_cmd(runner, printer_name, printer_maint::HP_ALIGN_BIN)
        }
        PrinterMaintenanceKind::HplipTestPage => {
            run_hplip_cmd(runner, printer_name, printer_maint::HP_TESTPAGE_BIN)
        }
    };

    let detail = match &result {
        Ok(msg) => msg.clone(),
        Err(err) => err.clone(),
    };
    let updated_log = printer_maint::default_history_path().and_then(|path| {
        printer_maint::record_maintenance_event(
            &path,
            printer_key,
            printer_name,
            &action_label,
            &detail,
            result.is_ok(),
        )
        .ok()
    });

    let _ = tx.send(ActionEvent::PrinterMaintFinished {
        printer_name: printer_name.to_owned(),
        action_label,
        result,
        log: updated_log,
    });
}

fn run_hplip_cmd(
    runner: &dyn CommandRunner,
    printer_name: &str,
    binary: &str,
) -> Result<String, String> {
    let cmd = printer_maint::plan_hplip_command(printer_name, binary)?;
    match runner.run(&cmd) {
        Ok(out) if !out.timed_out && out.success() => Ok("HPLIP maintenance completed.".to_owned()),
        Ok(out) if out.timed_out => Err("HPLIP maintenance command timed out.".to_owned()),
        Ok(out) => Err(format!(
            "HPLIP command failed: {}",
            out.stderr_text().trim()
        )),
        Err(e) => Err(format!("failed to run HPLIP command: {e}")),
    }
}

/// Synchronous testable helper for 1-click verified DebianUpdate self-upgrade:
/// downloads & SHA-256 verifies the `.deb` unprivileged via `stage_verified_self_update_deb` and
/// invokes `HelperRequest::InstallLocalDeb` via `runner`.
pub fn install_self_update_sync(
    runner: &dyn CommandRunner,
    release: &SelfUpdateRelease,
    staging_dir: &Path,
    respect_gate: bool,
) -> HelperRunOutcome {
    if respect_gate && !is_helper_verb_open(HelperVerb::InstallLocalDeb, &live_gate_root()) {
        let msg = format!(
            "DebianUpdate {} upgrade is ready, but privileged execution is currently in read-only mode ({}).",
            release.display_version,
            gate_closed_message(HelperVerb::InstallLocalDeb)
        );
        return HelperRunOutcome {
            verb: HelperVerb::InstallLocalDeb,
            exit: HelperExitKind::GateClosed(msg.clone()),
            events: Vec::new(),
            stderr: msg,
        };
    }

    match self_update::stage_verified_self_update_deb(runner, release, staging_dir) {
        Ok((deb_path, sha256)) => {
            let req = HelperRequest::InstallLocalDeb {
                deb_path,
                sha256,
                allow_mixed_archives: false,
            };
            run_helper_sync(runner, &req, respect_gate)
        }
        Err(err) => failed_helper_outcome(HelperVerb::InstallLocalDeb, err.to_string(), Vec::new()),
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::progress::{Phase, Step, StepId};
    use debian_update_core::runner::Output;
    use std::io;
    use std::sync::Mutex;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "debian-update-gui-actions-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    struct StubRunner<F>(F);
    impl<F> CommandRunner for StubRunner<F>
    where
        F: for<'a> Fn(&'a Cmd) -> io::Result<Output>,
    {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            (self.0)(cmd)
        }
    }

    /// Minimal valid 64-byte little-endian ELF64 header (no section headers) for AppImage tests.
    fn minimal_elf64(extra: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // little-endian
        buf[6] = 1; // version
        buf.extend_from_slice(extra);
        buf
    }

    /// Builds a minimal uncompressed POSIX ustar tar archive containing `(path, content)` entries.
    fn build_tar_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, data) in files {
            let mut hdr = [0u8; 512];
            let pbytes = path.as_bytes();
            hdr[..pbytes.len()].copy_from_slice(pbytes);
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let cksum_oct = format!("{cksum:06o}\0 ");
            hdr[148..156].copy_from_slice(cksum_oct.as_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            out.resize(out.len() + pad, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn pkexec_helper_cmd_validates_and_rejects_flag_smuggling() {
        let ok_req = HelperRequest::Install {
            packages: vec!["hyprland".to_owned()],
            allow_mixed_archives: false,
        };
        let cmd = build_pkexec_helper_cmd(&ok_req).expect("valid helper request");
        assert_eq!(
            cmd.argv(),
            &[PKEXEC_BIN, HELPER_BIN, "install", "--", "hyprland",]
        );

        let bad_req = HelperRequest::Install {
            packages: vec!["--force-yes".to_owned()],
            allow_mixed_archives: false,
        };
        assert!(build_pkexec_helper_cmd(&bad_req).is_err());

        // Verify all new Stage A helper verbs roundtrip cleanly through pkexec builder.
        let fw = build_pkexec_helper_cmd(&HelperRequest::ApplyFirewall {
            profile: "home".to_owned(),
        })
        .expect("apply-firewall cmd");
        assert!(fw.argv().contains(&"apply-firewall".to_owned()));

        let grp = build_pkexec_helper_cmd(&HelperRequest::ManageGroup {
            user: "alice".to_owned(),
            group: "dialout".to_owned(),
            add: true,
        })
        .expect("manage-group cmd");
        assert!(grp.argv().contains(&"manage-group".to_owned()));

        let src = build_pkexec_helper_cmd(&HelperRequest::ModernizeSources { assume_no: false })
            .expect("modernize-sources cmd");
        assert!(src.argv().contains(&"modernize-sources".to_owned()));
    }

    #[test]
    fn helper_jsonl_parsing_and_exit_classification() {
        let ev1 = jsonl::encode(&Event::RunStarted);
        let ev2 = jsonl::encode(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 3 },
        });
        let ev3 = jsonl::encode(&Event::Progress {
            phase: Phase::Install,
            percent: 55,
        });
        let stream = format!("{ev1}\nnot-json-noise\n{ev2}\n{ev3}\n");

        let runner = StubRunner(move |_cmd: &Cmd| {
            Ok(Output {
                code: Some(0),
                stdout: stream.as_bytes().to_vec(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });
        let outcome = run_helper_sync(&runner, &HelperRequest::Repair, false);
        assert_eq!(outcome.exit, HelperExitKind::Succeeded);
        assert_eq!(outcome.events.len(), 3);

        // Polkit dismiss (126/127)
        assert_eq!(
            classify_pkexec_exit(Some(126), "Request dismissed"),
            HelperExitKind::PolkitDismissed
        );
        assert_eq!(
            classify_pkexec_exit(Some(127), "Not authorized"),
            HelperExitKind::PolkitDismissed
        );

        // Helper EXIT_GATE_CLOSED (3)
        assert!(matches!(
            classify_pkexec_exit(Some(3), "gate closed"),
            HelperExitKind::GateClosed(_)
        ));

        // Open gate in Public Beta executes cleanly when respect_gate = true
        let open_res = run_helper_sync(&runner, &HelperRequest::Repair, true);
        assert!(matches!(open_res.exit, HelperExitKind::Succeeded));
    }

    #[test]
    fn flatpak_delegates_to_core_and_enforces_system_scope() {
        let seen: Mutex<Vec<Vec<String>>> = Mutex::new(Vec::new());
        let runner = StubRunner(|cmd: &Cmd| {
            seen.lock().expect("lock").push(cmd.argv());
            if cmd.args.first().map(String::as_str) == Some("search") {
                Ok(Output {
                    code: Some(0),
                    stdout: b"OBS Studio\tLive streaming\tcom.obsproject.Studio\t31.0.1\tstable\tflathub\n\
                              OBS Studio\tDuplicate\tcom.obsproject.Studio\t31.0.1\tstable\tflathub\n"
                        .to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                })
            } else {
                Ok(Output {
                    code: Some(0),
                    stdout: b"Done\n".to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                })
            }
        });

        let hits = run_flatpak_search(&runner, "obs").expect("search ok");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].app_id, "com.obsproject.Studio");
        assert!(run_flatpak_search(&runner, "--user").is_err());

        let inst = run_flatpak_install(&runner, "com.obsproject.Studio").expect("install ok");
        assert!(inst.contains("--system"));
        assert!(run_flatpak_install(&runner, "--user").is_err());

        let rem = run_flatpak_uninstall(&runner, "com.vysp3r.ProtonPlus").expect("uninstall ok");
        assert!(rem.contains("--system"));
        assert!(run_flatpak_uninstall(&runner, "--user").is_err());

        let upd = run_flatpak_update_all(&runner).expect("update ok");
        assert!(upd.contains("--system"));

        let calls = seen.lock().expect("lock");
        assert!(
            calls
                .iter()
                .all(|argv| !argv.contains(&"--user".to_owned()))
        );
        assert!(
            calls
                .iter()
                .any(|argv| argv.contains(&"--system".to_owned()))
        );
    }

    #[test]
    fn user_tweaks_delegate_to_core_and_refuse_system_or_unmanaged() {
        let home = temp_dir("tweaks");

        assert!(apply_user_tweak(&home, TweakId::TcpBbr).is_err());
        assert!(revert_user_tweak(&home, TweakId::TcpBbr).is_err());

        let written = apply_user_tweak(&home, TweakId::ShaderDiskCache).expect("apply user tweak");
        assert!(written.resolved_path.exists());
        let content = fs::read_to_string(&written.resolved_path).expect("read written tweak");
        assert!(content.starts_with(tweaks::MARKER_LINE));

        let removed =
            revert_user_tweak(&home, TweakId::ShaderDiskCache).expect("revert user tweak");
        assert_eq!(removed.resolved_path, written.resolved_path);
        assert!(!written.resolved_path.exists());

        fs::create_dir_all(written.resolved_path.parent().expect("parent")).expect("mkdir");
        fs::write(&written.resolved_path, "MESA_SHADER_CACHE_MAX_SIZE=2G\n")
            .expect("write unmanaged");
        assert!(apply_user_tweak(&home, TweakId::ShaderDiskCache).is_err());
        assert!(revert_user_tweak(&home, TweakId::ShaderDiskCache).is_err());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn user_doctor_fix_is_strictly_allowlisted() {
        let cmd = build_user_doctor_fix_cmd("desktop.sound").expect("allowlisted sound fix");
        assert_eq!(
            cmd.argv(),
            &[
                SYSTEMCTL_BIN,
                "--user",
                "restart",
                "pipewire.service",
                "wireplumber.service",
            ]
        );
        assert!(build_user_doctor_fix_cmd("desktop.sound; rm -rf /").is_err());
        assert!(build_user_doctor_fix_cmd("privileges.sudo_group").is_err());
    }

    #[test]
    fn appimage_delegates_install_update_check_rollback_and_takeover_to_core() {
        let root = temp_dir("appimage");
        let home = root.join("home");
        fs::create_dir_all(&home).expect("mkdir home");
        let src1 = root.join("Demo.AppImage");
        fs::write(&src1, minimal_elf64(b"version1")).expect("write v1");

        let dst = install_appimage_from_path(&home, &src1).expect("install v1");
        assert_eq!(fs::read(&dst).expect("read v1"), minimal_elf64(b"version1"));

        // Verify managed .desktop entry created with X-DebianUpdate-Managed=true
        let desk = home.join(".local/share/applications/debian-update-demo.desktop");
        let desk_text = fs::read_to_string(&desk).expect("read desktop");
        assert!(desk_text.contains("X-DebianUpdate-Managed=true"));

        // Stage v2 and apply verified atomic update (bypassing closed gate in unit test)
        let src2 = root.join("Demo-v2.AppImage");
        let v2_bytes = minimal_elf64(b"version2");
        fs::write(&src2, &v2_bytes).expect("write v2");
        let (sha256, _) =
            debian_update_core::debbuild::sha256_file(&src2, 1024 * 1024).expect("hash v2");
        let discovered = DiscoveredAppImage {
            path: dst.clone(),
            size_bytes: minimal_elf64(b"version1").len() as u64,
            prev_path: None,
            prev_size_bytes: 0,
            manager: ExternalManager::DebianUpdate,
            desktop_entry: Some(desk),
            elf_meta: None,
            update_source: UpdateSource::ElectronUpdater {
                manifest_url: "https://example.org/releases/latest-linux.yml".to_owned(),
            },
        };

        // Atomic swap works with respect_gate = true in Public Beta and creates .prev
        let prev = apply_verified_appimage_update(&discovered, &src2, &sha256, true)
            .expect("atomic update");
        assert_eq!(fs::read(&dst).expect("read v2"), v2_bytes);
        assert_eq!(
            fs::read(&prev).expect("read prev"),
            minimal_elf64(b"version1")
        );

        // Rollback via core::appimage::rollback_appimage restores v1
        rollback_appimage(&discovered).expect("rollback");
        assert_eq!(
            fs::read(&dst).expect("read restored"),
            minimal_elf64(b"version1")
        );

        // Update check via core::appimage::check_appimage_update
        let runner = StubRunner(|_cmd: &Cmd| {
            Ok(Output {
                code: Some(0),
                stdout:
                    b"version: 2.0.0\npath: Demo-2.0.0.AppImage\nsha512: abcdef123456\nsize: 1024\n"
                        .to_vec(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });
        let summary = check_appimage_updates(&runner, &[discovered]).expect("check updates");
        assert!(summary.contains("2.0.0"));
        assert!(summary.contains("ready to apply") || summary.contains("update"));

        // Non-destructive Gear Lever takeover creates .desktop.bak
        let gl_desk = home.join(".local/share/applications/gearlever_heroic.desktop");
        fs::write(
            &gl_desk,
            format!(
                "[Desktop Entry]\nType=Application\nName=Heroic\nExec={}\n",
                dst.display()
            ),
        )
        .expect("write gearlever desktop");
        let gl_app = DiscoveredAppImage {
            path: dst,
            size_bytes: 64,
            prev_path: None,
            prev_size_bytes: 0,
            manager: ExternalManager::GearLever,
            desktop_entry: Some(gl_desk.clone()),
            elf_meta: None,
            update_source: UpdateSource::None,
        };
        let adopted_msg = adopt_appimage(&home, &gl_app).expect("takeover");
        assert!(adopted_msg.contains(".bak"));
        assert!(
            home.join(".local/share/applications/gearlever_heroic.desktop.bak")
                .exists()
        );
        let new_gl = fs::read_to_string(&gl_desk).expect("read adopted");
        assert!(new_gl.contains("X-DebianUpdate-Managed=true"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hyprland_user_config_deploy_uses_canonical_curated_templates_with_backup() {
        let home = temp_dir("hypr");
        let existing = home.join(".config/hypr/hyprland.lua");
        fs::create_dir_all(existing.parent().expect("parent")).expect("mkdir");
        fs::write(&existing, "-- user custom hyprland.lua\n").expect("write existing");

        let summary = deploy_hyprland_user_config(&home, &GpuProfile::SingleNvidia)
            .expect("deploy hyprland config");
        assert!(summary.contains("1 backed up"));
        assert!(home.join(".config/hypr/debian-update-cursor.conf").exists());
        assert!(
            home.join(".config/hypr/modules/debian-update-cursor.lua")
                .exists()
        );
        assert!(home.join(".config/noctalia/config.toml").exists());

        let cursor_conf = fs::read_to_string(home.join(".config/hypr/debian-update-cursor.conf"))
            .expect("read cursor conf");
        assert!(cursor_conf.contains("Norse-Cursor-Type-1"));
        let cursor_lua =
            fs::read_to_string(home.join(".config/hypr/modules/debian-update-cursor.lua"))
                .expect("read cursor lua");
        assert!(cursor_lua.contains("Norse-Cursor-Type-1"));
        assert!(cursor_lua.contains("HYPRCURSOR_THEME"));

        let has_bak = fs::read_dir(existing.parent().expect("parent"))
            .expect("read dir")
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".bak-"));
        assert!(has_bak, "expected .bak-* backup next to hyprland.lua");

        // Verify deployed autostart, generic monitor, NVIDIA env, Noctalia TOML, and Fastfetch JSON
        // contain zero personal monitor names, personal paths, or internal Norse dev tools.
        let autostart = fs::read_to_string(home.join(".config/hypr/modules/autostart.lua"))
            .expect("read autostart.lua");
        assert!(autostart.contains("debian-update-tray"));
        assert!(autostart.contains("noctalia"));

        let monitors = fs::read_to_string(home.join(".config/hypr/modules/monitors.lua"))
            .expect("read monitors.lua");
        assert!(monitors.contains("monitor = , preferred, auto, 1"));
        assert!(monitors.contains("mode = \"preferred\""));

        let hw = fs::read_to_string(home.join(".config/hypr/modules/debian-update-hw.lua"))
            .expect("read debian-update-hw.lua");
        assert!(hw.contains("LIBVA_DRIVER_NAME"));
        assert!(hw.contains("NVD_BACKEND"));

        let noctalia_toml = fs::read_to_string(home.join(".config/noctalia/config.toml"))
            .expect("read noctalia config.toml");
        assert!(noctalia_toml.contains("config_version = 20"));

        let ff_jsonc = fs::read_to_string(home.join(".config/fastfetch/config.jsonc"))
            .expect("read fastfetch config.jsonc");
        let ff_json: String = ff_jsonc
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let ff_val: serde_json::Value =
            serde_json::from_str(&ff_json).expect("deployed fastfetch config must be valid JSON");
        assert!(ff_val.is_object());

        for rel in [
            "hypr/hyprland.lua",
            "hypr/modules/autostart.lua",
            "hypr/modules/monitors.lua",
            "hypr/modules/appearance.lua",
            "hypr/modules/animations.lua",
            "hypr/modules/keybinds.lua",
            "hypr/modules/debian-update-hw.lua",
            "hypr/modules/user.lua",
            "noctalia/config.toml",
            "fastfetch/config.jsonc",
        ] {
            let content = fs::read_to_string(home.join(".config").join(rel))
                .unwrap_or_else(|e| panic!("read {rel}: {e}"));
            let lower = content.to_ascii_lowercase();
            for forbidden in [
                "dp-2",
                "dp-3",
                "/home/",
                "01_runeforge",
                "11_frostshell",
                "10_hyprsettings",
                "norseparacad",
                "ssd1",
                "ssd2",
                "icedrop",
                "norsehyprsettings",
            ] {
                assert!(
                    !lower.contains(forbidden),
                    "deployed {rel} must not contain '{forbidden}'"
                );
            }
        }

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn deploy_curated_app_config_writes_mangohud_and_gamemode_with_bak_backup() {
        let home = temp_dir("curated-cfg");
        let mh_path = home.join(".config/MangoHud/MangoHud.conf");
        fs::create_dir_all(mh_path.parent().expect("parent")).expect("mkdir");
        fs::write(&mh_path, "# custom user mangohud\nfps\n").expect("write existing");

        let mh_summary =
            deploy_curated_app_config(&home, "mangohud").expect("deploy mangohud config");
        assert!(mh_summary.contains("1 backed up"));
        let mh_written = fs::read_to_string(&mh_path).expect("read mangohud");
        assert!(mh_written.contains("background_alpha=0.55"));
        let has_mh_bak = fs::read_dir(mh_path.parent().expect("parent"))
            .expect("read dir")
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".bak-"));
        assert!(has_mh_bak, "expected .bak-* backup next to MangoHud.conf");

        let gm_summary =
            deploy_curated_app_config(&home, "gamemode").expect("deploy gamemode config");
        assert!(gm_summary.contains("1 written"));
        let gm_written =
            fs::read_to_string(home.join(".config/gamemode.ini")).expect("read gamemode.ini");
        assert!(gm_written.contains("renice=10"));

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn cachyos_mirror_probe_delegates_to_core_cachyos_mirror_and_respects_tier_lock() {
        let sha_k = "a".repeat(64);
        let sha_h = "b".repeat(64);
        let desc_k = format!(
            "%FILENAME%\nlinux-cachyos-7.3.5-2-x86_64_v4.pkg.tar.zst\n\n\
             %NAME%\nlinux-cachyos\n\n\
             %VERSION%\n7.3.5-2\n\n\
             %SHA256SUM%\n{sha_k}\n"
        );
        let desc_h = format!(
            "%FILENAME%\nlinux-cachyos-headers-7.3.5-2-x86_64_v4.pkg.tar.zst\n\n\
             %NAME%\nlinux-cachyos-headers\n\n\
             %VERSION%\n7.3.5-2\n\n\
             %SHA256SUM%\n{sha_h}\n"
        );
        let db_tar = build_tar_bytes(&[
            ("linux-cachyos-7.3.5-2/desc", desc_k.as_bytes()),
            ("linux-cachyos-headers-7.3.5-2/desc", desc_h.as_bytes()),
        ]);

        let runner = StubRunner(move |cmd: &Cmd| {
            if cmd.program == cachyos::GPGV {
                let status = format!(
                    "[GNUPG:] GOODSIG F3B607488DB35A47 CachyOS <admin@cachyos.org>\n\
                     [GNUPG:] VALIDSIG {} 2026-12-05 1796472000 0 4 0 1 10 00 {}\n",
                    cachyos::CACHYOS_PRIMARY_GPG_FINGERPRINT,
                    cachyos::CACHYOS_PRIMARY_GPG_FINGERPRINT,
                );
                return Ok(Output {
                    code: Some(0),
                    stdout: status.into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            // Find `--output <path>` and write the synthetic `.db` or `.db.sig` file there.
            if let Some(pos) = cmd.args.iter().position(|a| a == "--output")
                && let Some(dest) = cmd.args.get(pos + 1)
            {
                if cmd
                    .args
                    .iter()
                    .any(|a| a.ends_with("cachyos-znver4.db.sig"))
                {
                    fs::write(dest, b"SIG-DB").expect("write mock sig");
                    return Ok(Output {
                        code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        timed_out: false,
                    });
                }
                if cmd.args.iter().any(|a| a.ends_with("cachyos-znver4.db")) {
                    fs::write(dest, &db_tar).expect("write mock db");
                    return Ok(Output {
                        code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        timed_out: false,
                    });
                }
            }
            Ok(Output {
                code: Some(22),
                stdout: Vec::new(),
                stderr: b"404".to_vec(),
                timed_out: false,
            })
        });

        let status = probe_cachyos_mirror(&runner, CpuLevel::Znver4, CachyOsTrack::Standard)
            .expect("probe mirror");
        assert_eq!(status.winning_repo, "cachyos-znver4");
        assert_eq!(status.version, "7.3.5-2");
        assert_eq!(status.package_name, "linux-cachyos");
        assert!(status.mirror_url.contains("x86_64_v4/cachyos-znver4"));
    }

    #[test]
    fn cachyos_kernel_and_nvidia_one_click_respect_open_gates_and_rustguard() {
        let staging = temp_dir("gate-check");
        let noop_runner = StubRunner(|_cmd: &Cmd| {
            panic!("legacy Fermi GPU must be refused before invoking external commands");
        });

        assert!(KERNEL_INSTALL_OPEN);
        assert!(NVIDIA_INSTALL_OPEN);

        // Unsupported legacy Fermi GPU is refused by RustGuard before invoking external commands.
        let fermi = PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x06c0,
            generation: nvidia::classify_pci_device_id(0x06c0),
        };
        let blocked = stage_and_apply_nvidia_bundle(
            &noop_runner,
            CpuLevel::V3,
            &[fermi],
            &[],
            false,
            false,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            &staging,
            true,
        );
        assert!(matches!(blocked.exit, HelperExitKind::Failed { .. }));

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn limine_helper_verbs_validate_argv_and_respect_open_gates() {
        let ok_runner = StubRunner(|cmd: &Cmd| {
            assert_eq!(cmd.program, PKEXEC_BIN);
            assert_eq!(cmd.args.first().map(String::as_str), Some(HELPER_BIN));
            Ok(Output {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });
        let clean_root = temp_dir("limine-gates");
        let root = SysRoot::at(&clean_root);

        let requests = [
            HelperRequest::LimineDeploy {
                test_once: true,
                signer_mode: "shim-mok".to_owned(),
            },
            HelperRequest::LimineCommit {
                kernel_version: None,
            },
            HelperRequest::LimineRollbackGrub {
                purge_limine_dir: false,
            },
            HelperRequest::LimineSnapperSync { depth: 5 },
            HelperRequest::LimineSbctlSetup {
                include_microsoft: true,
            },
            HelperRequest::LimineCheckHash,
            HelperRequest::LimineApplyConfig {
                config_path: PathBuf::from("/tmp/norse-limine.conf"),
                config_sha256: "a".repeat(64),
                wallpaper_path: None,
                wallpaper_sha256: None,
            },
        ];

        for req in requests {
            let verb = req.verb();
            assert!(is_helper_verb_open(verb, &root));
            let cmd = build_pkexec_helper_cmd(&req).expect("valid limine pkexec cmd");
            assert_eq!(cmd.program, PKEXEC_BIN);
            assert_eq!(cmd.args.first().map(String::as_str), Some(HELPER_BIN));
            assert_eq!(cmd.args.get(1).map(String::as_str), Some(verb.as_str()));

            let outcome = run_helper_sync(&ok_runner, &req, true);
            assert_eq!(outcome.verb, verb);
            assert_eq!(outcome.exit, HelperExitKind::Succeeded);
        }

        // Verify CachyOS Python site-packages -> Debian dist-packages remapping & Arch metadata rejection.
        assert_eq!(
            remap_cachyos_app_dest_path(Path::new(
                "usr/lib/python3.13/site-packages/lutris/gui/application.py"
            )),
            Some("/usr/lib/python3/dist-packages/lutris/gui/application.py".to_owned())
        );
        assert_eq!(
            remap_cachyos_app_dest_path(Path::new("opt/Heroic/heroic")),
            Some("/opt/Heroic/heroic".to_owned())
        );
        assert_eq!(remap_cachyos_app_dest_path(Path::new(".PKGINFO")), None);
        assert_eq!(remap_cachyos_app_dest_path(Path::new("etc/passwd")), None);

        // Mode 2 sbctl without --microsoft must be rejected at validation time.
        let invalid_sbctl = HelperRequest::LimineSbctlSetup {
            include_microsoft: false,
        };
        assert!(build_pkexec_helper_cmd(&invalid_sbctl).is_err());

        // GRUB CMDLINE helper verb: valid argv, open grub-write gate in Public Beta, rejects unsafe tokens.
        const { assert!(debian_update_core::grub::GRUB_WRITE_OPEN) };
        let grub_req = HelperRequest::GrubUpdateCmdline {
            cmdline: "quiet splash".to_owned(),
        };
        let grub_verb = grub_req.verb();
        assert_eq!(grub_verb.as_str(), "grub-update-cmdline");
        assert!(is_helper_verb_open(grub_verb, &root));
        let grub_cmd = build_pkexec_helper_cmd(&grub_req).expect("valid grub pkexec cmd");
        assert_eq!(grub_cmd.program, PKEXEC_BIN);
        assert_eq!(grub_cmd.args.first().map(String::as_str), Some(HELPER_BIN));
        assert_eq!(
            grub_cmd.args.get(1).map(String::as_str),
            Some("grub-update-cmdline")
        );
        let grub_outcome = run_helper_sync(&ok_runner, &grub_req, true);
        assert_eq!(grub_outcome.verb, grub_verb);
        assert!(matches!(grub_outcome.exit, HelperExitKind::Succeeded));
        for bad in ["quiet ;reboot", "quiet root=/dev/sda1"] {
            let bad_req = HelperRequest::GrubUpdateCmdline {
                cmdline: bad.to_owned(),
            };
            assert!(
                build_pkexec_helper_cmd(&bad_req).is_err(),
                "must reject unsafe GRUB cmdline '{bad}'"
            );
        }

        let _ = fs::remove_dir_all(&clean_root);
    }

    #[test]
    fn noctalia_builder_cmd_and_hyprland_noctalia_one_flow_work_end_to_end() {
        let staging = temp_dir("noctalia-flow");
        let script =
            find_noctalia_builder_script().expect("repo fallback finds build-noctalia-deb.sh");

        // Command builder validates version & supports both --fetch-release-tag and pinned --sha256.
        let fetch_cmd =
            build_noctalia_deb_cmd(&script, "5.6.0", &staging, None).expect("fetch cmd");
        assert_eq!(fetch_cmd.program, BASH_BIN);
        assert!(fetch_cmd.args.contains(&"--fetch-release-tag".to_owned()));
        assert!(fetch_cmd.args.contains(&"5.6.0".to_owned()));

        let pin = "a".repeat(64);
        let pinned_cmd =
            build_noctalia_deb_cmd(&script, "v5.6.1", &staging, Some(&pin)).expect("pinned cmd");
        assert!(pinned_cmd.args.contains(&"--sha256".to_owned()));
        assert!(pinned_cmd.args.contains(&pin));
        assert!(build_noctalia_deb_cmd(&script, "4.9.0", &staging, None).is_err());
        assert!(build_noctalia_deb_cmd(&script, "5.6.0", &staging, Some("not-hex")).is_err());

        // 1. Open-gate full 3-step flow: APT install -> build-noctalia-deb.sh -> install-local-deb.
        let deb_path = staging.join("noctalia_5.6.0-1~norse1_amd64.deb");
        let deb_payload = b"synthetic-noctalia-5.6.0-deb";
        let deb_path_for_stub = deb_path.clone();
        let seen_cmds = std::sync::Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let seen_cmds_cb = std::sync::Arc::clone(&seen_cmds);

        let flow_runner = StubRunner(move |cmd: &Cmd| {
            seen_cmds_cb.lock().expect("lock").push(cmd.argv());
            if cmd.program == BASH_BIN {
                fs::write(&deb_path_for_stub, deb_payload).expect("write built deb");
                let (sha, _) =
                    debian_update_core::debbuild::sha256_file(&deb_path_for_stub, 1024 * 1024)
                        .expect("hash built deb");
                let out = format!(
                    "Built {}\nDEBIAN_UPDATE_NOCTALIA_DEB={}\nDEBIAN_UPDATE_NOCTALIA_SHA256={}\n",
                    deb_path_for_stub.display(),
                    deb_path_for_stub.display(),
                    sha
                );
                return Ok(Output {
                    code: Some(0),
                    stdout: out.into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            Ok(Output {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });

        let mut progress_msgs = Vec::new();
        let outcome = install_hyprland_and_noctalia_sync(
            &flow_runner,
            &["hyprland".to_owned(), "xwayland".to_owned()],
            "5.6.0",
            true,
            Some(&script),
            &staging,
            false,
            &mut |m| progress_msgs.push(m),
        );
        assert_eq!(outcome.exit, HelperExitKind::Succeeded);
        assert_eq!(outcome.verb, HelperVerb::InstallLocalDeb);
        assert!(progress_msgs.len() >= 3);

        let calls = seen_cmds.lock().expect("lock");
        let non_curl: Vec<&Vec<String>> = calls
            .iter()
            .filter(|c| c.first().map(String::as_str) != Some(CURL_BIN))
            .collect();
        assert_eq!(
            non_curl.len(),
            3,
            "expected APT install, bash builder, install-local-deb (got {non_curl:?})"
        );
        assert_eq!(non_curl[0][0], PKEXEC_BIN);
        assert_eq!(non_curl[0][2], "install");
        assert!(non_curl[0].contains(&"xwayland".to_owned()));
        assert_eq!(non_curl[1][0], BASH_BIN);
        assert!(non_curl[1].contains(&"--fetch-release-tag".to_owned()));
        assert_eq!(non_curl[2][0], PKEXEC_BIN);
        assert_eq!(non_curl[2][2], "install-local-deb");
        assert!(non_curl[2].contains(&deb_path.display().to_string()));

        // ProgressToast is non-terminal; HyprlandNoctaliaFinished is terminal.
        assert!(!ActionEvent::ProgressToast("step".to_owned()).is_terminal());
        assert!(ActionEvent::HyprlandNoctaliaFinished(outcome).is_terminal());

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn install_hyprland_noctalia_falls_back_to_live_dpkg_when_flag_is_false() {
        let staging = create_private_temp_staging("noctalia-dpkg-fallback").expect("staging");
        let script = staging.join("build-noctalia-deb.sh");
        fs::write(&script, "#!/bin/sh\nexit 0\n").expect("write script");
        let deb_path = staging.join("noctalia_5.6.0-1~norse1_amd64.deb");
        fs::write(&deb_path, b"fake-noctalia-deb-payload").expect("write deb");

        let seen_cmds = std::sync::Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let seen_ref = std::sync::Arc::clone(&seen_cmds);
        let deb_path_for_stub = deb_path.clone();

        let runner = StubRunner(move |cmd: &Cmd| {
            let argv = cmd.argv().to_vec();
            seen_ref.lock().expect("lock").push(argv.clone());
            if argv.first().map(String::as_str) == Some(debian_update_core::dpkg::DPKG_QUERY) {
                return Ok(Output {
                    code: Some(0),
                    stdout: b"hyprland\t0.57.2+ds-1\tamd64\tii \thyprland\n".to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if argv.first().map(String::as_str) == Some(BASH_BIN) {
                let (sha, _) =
                    debian_update_core::debbuild::sha256_file(&deb_path_for_stub, 1024 * 1024)
                        .expect("hash built deb");
                let out = format!(
                    "DEBIAN_UPDATE_NOCTALIA_DEB={}\nDEBIAN_UPDATE_NOCTALIA_SHA256={}\n",
                    deb_path_for_stub.display(),
                    sha
                );
                return Ok(Output {
                    code: Some(0),
                    stdout: out.into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            Ok(Output {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });

        let outcome = install_hyprland_and_noctalia_sync(
            &runner,
            &[],
            "5.6.0",
            false,
            Some(&script),
            &staging,
            false,
            &mut |_| {},
        );
        assert_eq!(outcome.exit, HelperExitKind::Succeeded);
        let calls = seen_cmds.lock().expect("lock");
        assert!(
            calls
                .iter()
                .any(|c| c.first().map(String::as_str) == Some(BASH_BIN))
        );
        assert!(
            calls
                .iter()
                .any(|c| c.get(2).map(String::as_str) == Some("install-local-deb"))
        );

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn apt_search_ranks_exact_and_prefix_first_and_rejects_flags() {
        let runner = StubRunner(|cmd: &Cmd| {
            let argv = cmd.argv();
            if argv.first().map(String::as_str) == Some(APT_CACHE_BIN) {
                Ok(Output {
                    code: Some(0),
                    stdout: b"z-tool - mentions btop in summary\nbtop-extra - extra plugin\nbtop - Resource monitor that shows usage\nmy-btop - wrapper\n"
                        .to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                })
            } else {
                Ok(Output {
                    code: Some(0),
                    stdout: b"btop\t1.4.0-1\tamd64\tii \tutils\n".to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                })
            }
        });

        assert!(run_apt_search(&runner, "").is_err());
        assert!(run_apt_search(&runner, "--names-only").is_err());

        let hits = run_apt_search(&runner, "btop").expect("apt search succeeds");
        let names: Vec<&str> = hits.iter().map(|h| h.package.as_str()).collect();
        assert_eq!(names, vec!["btop", "btop-extra", "my-btop", "z-tool"]);
        assert!(hits[0].installed);
        assert!(!hits[1].installed);
    }

    #[test]
    fn staging_dir_prefers_xdg_cache_then_home_and_refuses_symlinks() {
        assert_eq!(
            resolve_staging_base_dir(Some("/xdg/cache"), Some("/home/alice")),
            PathBuf::from("/xdg/cache/debian-update/stage")
        );
        assert_eq!(
            resolve_staging_base_dir(Some("relative/path"), Some("/home/alice")),
            PathBuf::from("/home/alice/.cache/debian-update/stage")
        );
        assert_eq!(
            resolve_staging_base_dir(None, Some("/home/alice")),
            PathBuf::from("/home/alice/.cache/debian-update/stage")
        );
        assert_eq!(
            resolve_staging_base_dir(None, None),
            std::env::temp_dir().join("debian-update-stage")
        );

        let root = temp_dir("private-stage");
        let stage_root = root.join("cache/debian-update/stage");
        let dir1 = create_private_temp_staging_in(&stage_root, "eac-test").expect("stage 1");
        let dir2 = create_private_temp_staging_in(&stage_root, "eac-test").expect("stage 2");
        assert_ne!(dir1, dir2);
        assert_eq!(
            fs::symlink_metadata(&dir1)
                .expect("meta1")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&stage_root)
                .expect("stage root meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // Symlinked stage parent must be refused.
        let sym_target = root.join("real-target");
        fs::create_dir(&sym_target).expect("mkdir target");
        let sym_parent = root.join("sym-stage");
        std::os::unix::fs::symlink(&sym_target, &sym_parent).expect("create symlink");
        let err = create_private_temp_staging_in(&sym_parent, "eac-test")
            .expect_err("must refuse symlinked stage parent");
        assert!(err.contains("symlink"), "got: {err}");

        // Invalid label with traversal/slash is refused.
        assert!(create_private_temp_staging_in(&stage_root, "../escape").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn noctalia_builder_root_script_check_rejects_symlinks_non_root_and_writable_modes() {
        assert!(is_trusted_root_script_meta(false, true, 0, 0o100755));
        assert!(is_trusted_root_script_meta(false, true, 0, 0o100644));
        assert!(!is_trusted_root_script_meta(true, true, 0, 0o100755));
        assert!(!is_trusted_root_script_meta(false, false, 0, 0o040755));
        assert!(!is_trusted_root_script_meta(false, true, 1000, 0o100755));
        assert!(!is_trusted_root_script_meta(false, true, 0, 0o100775));
        assert!(!is_trusted_root_script_meta(false, true, 0, 0o100757));
    }

    #[test]
    fn lact_url_validation_and_debian_amd64_asset_selection() {
        // Allowlisted GitHub hosts pass.
        for ok_url in [
            LACT_RELEASES_API,
            "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.amd64.debian-13.deb",
            "https://objects.githubusercontent.com/github-production-release-asset/12345/lact.deb?token=abc",
            "https://release-assets.githubusercontent.com/github-production-release-asset/12345/lact.deb",
        ] {
            assert!(
                validate_lact_https_url(ok_url).is_ok(),
                "expected allowed URL: {ok_url}"
            );
        }
        // Non-HTTPS, untrusted hosts, userinfo, ports, traversal, and whitespace fail.
        for bad_url in [
            "http://github.com/ilya-zlobintsev/LACT/releases/latest",
            "https://evil.example.com/lact-0.7.4-0.amd64.debian-13.deb",
            "https://github.com.evil.example/lact.deb",
            "https://user@github.com/lact.deb",
            "https://github.com:8443/lact.deb",
            "https://github.com/ilya-zlobintsev/../escape/lact.deb",
            "https://github.com/ilya-zlobintsev/LACT/lact.deb --evil",
        ] {
            assert!(
                validate_lact_https_url(bad_url).is_err(),
                "expected rejected URL: {bad_url}"
            );
        }

        // Prefers debian-13 full GUI over debian-sid, debian-12, ubuntu, headless, rpm, tar.gz, arm64.
        let json_full = r#"{
            "tag_name": "v0.7.4",
            "assets": [
                {"name": "lact-0.7.4-0.x86_64.fedora-41.rpm", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.x86_64.fedora-41.rpm"},
                {"name": "lact-0.7.4.tar.gz", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4.tar.gz"},
                {"name": "lact-0.7.4-0.arm64.debian-13.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.arm64.debian-13.deb"},
                {"name": "lact-headless-0.7.4-0.amd64.debian-13.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-headless-0.7.4-0.amd64.debian-13.deb"},
                {"name": "lact-0.7.4-0.amd64.ubuntu-2404.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.amd64.ubuntu-2404.deb"},
                {"name": "lact-0.7.4-0.amd64.debian-sid.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.amd64.debian-sid.deb"},
                {"name": "lact-0.7.4-0.amd64.debian-13.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.amd64.debian-13.deb"}
            ]
        }"#;
        let picked = select_lact_debian_amd64_asset(json_full).expect("pick debian-13 deb");
        assert_eq!(picked.tag_name, "v0.7.4");
        assert_eq!(picked.asset_name, "lact-0.7.4-0.amd64.debian-13.deb");

        // Falls back cleanly to debian-sid -> ubuntu -> headless when higher tiers are absent.
        let json_sid = r#"{
            "tag_name": "v0.7.4",
            "assets": [
                {"name": "lact-0.7.4-0.amd64.ubuntu-2404.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.amd64.ubuntu-2404.deb"},
                {"name": "lact-0.7.4-0.amd64.debian-sid.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.amd64.debian-sid.deb"}
            ]
        }"#;
        assert_eq!(
            select_lact_debian_amd64_asset(json_sid)
                .expect("pick sid")
                .asset_name,
            "lact-0.7.4-0.amd64.debian-sid.deb"
        );

        let json_headless_only = r#"{
            "tag_name": "v0.7.4",
            "assets": [
                {"name": "lact-headless-0.7.4-0.amd64.debian-13.deb", "browser_download_url": "https://release-assets.githubusercontent.com/123/lact-headless-0.7.4-0.amd64.debian-13.deb"}
            ]
        }"#;
        assert_eq!(
            select_lact_debian_amd64_asset(json_headless_only)
                .expect("pick headless fallback")
                .asset_name,
            "lact-headless-0.7.4-0.amd64.debian-13.deb"
        );

        // Rejects releases that only contain .rpm, .tar.gz, arm64, or untrusted host URLs.
        let json_no_deb = r#"{
            "tag_name": "v0.7.4",
            "assets": [
                {"name": "lact-0.7.4-0.x86_64.rpm", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.x86_64.rpm"},
                {"name": "lact-0.7.4.tar.gz", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4.tar.gz"},
                {"name": "lact-0.7.4-0.arm64.debian-13.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.arm64.debian-13.deb"},
                {"name": "lact-0.7.4-0.amd64.debian-13.deb", "browser_download_url": "https://evil.example.com/lact-0.7.4-0.amd64.debian-13.deb"}
            ]
        }"#;
        assert!(select_lact_debian_amd64_asset(json_no_deb).is_err());
    }

    #[test]
    fn curated_lact_sync_stages_unprivileged_and_passes_sha256_to_install_local_deb() {
        let staging = temp_dir("curated-lact-flow");
        let deb_payload = b"!<arch>\nsynthetic-lact-deb-bytes";
        let expected_sha = debbuild::sha256_bytes(deb_payload);
        let api_json = r#"{
            "tag_name": "v0.7.4",
            "assets": [
                {"name": "lact-0.7.4-0.amd64.debian-13.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.7.4/lact-0.7.4-0.amd64.debian-13.deb"}
            ]
        }"#;

        let runner = StubRunner(move |cmd: &Cmd| {
            if cmd.program == CURL_BIN {
                if let Some(pos) = cmd.args.iter().position(|a| a == "--output") {
                    let out_path = PathBuf::from(&cmd.args[pos + 1]);
                    fs::write(&out_path, deb_payload).expect("write downloaded lact deb");
                    return Ok(Output {
                        code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        timed_out: false,
                    });
                }
                return Ok(Output {
                    code: Some(0),
                    stdout: api_json.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == PKEXEC_BIN {
                assert!(cmd.args.iter().any(|a| a == "install-local-deb"));
                assert!(cmd.args.iter().any(|a| a == &expected_sha));
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            panic!("unexpected command: {} {:?}", cmd.program, cmd.args);
        });

        let mut toasts = Vec::new();
        let outcome = install_curated_lact_sync(&runner, &staging, false, &mut |m| {
            toasts.push(m);
        });
        assert_eq!(outcome.exit, HelperExitKind::Succeeded);
        assert_eq!(outcome.verb, HelperVerb::InstallLocalDeb);
        assert!(toasts.len() >= 3);

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn scx_and_ananicy_deb_repackaging_and_validation() {
        // Version sanitization.
        assert_eq!(
            sanitize_arch_version_for_deb("1.0.9-1").expect("ver"),
            "1.0.9-1~norse1"
        );
        assert_eq!(
            sanitize_arch_version_for_deb("v1.0.9_rc1").expect("ver"),
            "1.0.9.rc1-1~norse1"
        );
        assert!(sanitize_arch_version_for_deb("bad;ver").is_err());
        assert!(sanitize_arch_version_for_deb("").is_err());

        let root = temp_dir("curated-scx-ananicy");
        let sys_runner = SystemRunner;

        // 1. SCX repackaging: packs /usr/bin/scx_* + systemd unit, rejects missing binaries.
        let empty_scx = root.join("scx-empty");
        fs::create_dir_all(empty_scx.join("usr/bin")).expect("mkdir");
        assert!(
            build_scx_scheds_deb(&sys_runner, &empty_scx, "1.0.9-1", &root.join("out-empty"))
                .is_err()
        );

        let scx_tree = root.join("scx-tree");
        fs::create_dir_all(scx_tree.join("usr/bin")).expect("mkdir bin");
        fs::create_dir_all(scx_tree.join("usr/lib/systemd/system")).expect("mkdir unit");
        fs::create_dir_all(scx_tree.join("etc/default")).expect("mkdir default");
        fs::write(scx_tree.join("usr/bin/scx_lavd"), b"\x7fELFfake-scx-lavd").expect("write lavd");
        fs::write(
            scx_tree.join("usr/bin/scx_bpfland"),
            b"\x7fELFfake-scx-bpfland",
        )
        .expect("write bpfland");
        fs::write(scx_tree.join("usr/bin/unrelated_tool"), b"ignore-me").expect("write unrelated");
        fs::write(
            scx_tree.join("usr/lib/systemd/system/scx.service"),
            b"[Unit]\nDescription=SCX\n",
        )
        .expect("write unit");
        fs::write(
            scx_tree.join("etc/default/scx"),
            b"SCX_SCHEDULER=scx_lavd\n",
        )
        .expect("write cfg");

        let scx_deb =
            build_scx_scheds_deb(&sys_runner, &scx_tree, "1.0.9-1", &root.join("scx-out"))
                .expect("build scx-scheds-norse deb");
        assert!(scx_deb.path.is_file());
        assert_eq!(scx_deb.sha256.len(), 64);
        assert!(
            scx_deb
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "scx-scheds-norse_1.0.9-1~norse1_amd64.deb")
        );
        let scx_bytes = fs::read(&scx_deb.path).expect("read scx deb");
        assert!(scx_bytes.starts_with(debbuild::AR_MAGIC));

        // 2. Ananicy-rules repackaging: packs /etc/ananicy.d/** into _all.deb, skips symlinks.
        let empty_rules = root.join("rules-empty");
        fs::create_dir_all(empty_rules.join("etc/ananicy.d")).expect("mkdir rules");
        assert!(
            build_cachyos_ananicy_rules_deb(
                &sys_runner,
                &empty_rules,
                "1:1.1.4-1",
                &root.join("rules-out-empty")
            )
            .is_err()
        );

        let rules_tree = root.join("rules-tree");
        fs::create_dir_all(rules_tree.join("etc/ananicy.d/00-default")).expect("mkdir sub");
        fs::write(
            rules_tree.join("etc/ananicy.d/00-default/games.rules"),
            b"{\"name\": \"steam\", \"type\": \"Game\"}\n",
        )
        .expect("write rule");
        fs::write(
            rules_tree.join("etc/ananicy.d/00-types.types"),
            b"{\"type\": \"Game\", \"nice\": -5}\n",
        )
        .expect("write types");
        std::os::unix::fs::symlink(
            "/etc/passwd",
            rules_tree.join("etc/ananicy.d/evil-symlink.rules"),
        )
        .expect("create symlink");

        let rules_deb = build_cachyos_ananicy_rules_deb(
            &sys_runner,
            &rules_tree,
            "1:1.1.4-1",
            &root.join("rules-out"),
        )
        .expect("build cachyos-ananicy-rules-norse deb");
        assert!(rules_deb.path.is_file());
        assert_eq!(rules_deb.sha256.len(), 64);
        assert!(
            rules_deb
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "cachyos-ananicy-rules-norse_1.1.1.4-1~norse1_all.deb")
        );
        let rules_bytes = fs::read(&rules_deb.path).expect("read rules deb");
        assert!(rules_bytes.starts_with(debbuild::AR_MAGIC));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn curated_scx_apt_fast_path_ananicy_missing_apt_and_hyprland_barebones_safety() {
        // 1. SCX takes Debian APT fast-path when `apt-cache show scx` succeeds.
        let staging = temp_dir("curated-scx-apt");
        let scx_apt_runner = StubRunner(|cmd: &Cmd| {
            if cmd.program == APT_CACHE_BIN {
                return Ok(Output {
                    code: Some(0),
                    stdout: b"Package: scx\nVersion: 1.0.9-1\n".to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == PKEXEC_BIN {
                assert!(cmd.args.iter().any(|a| a == "install"));
                assert!(cmd.args.iter().any(|a| a == "scx"));
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            panic!("unexpected command: {} {:?}", cmd.program, cmd.args);
        });
        let scx_out = install_curated_scx_sync(
            &scx_apt_runner,
            CpuLevel::V3,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            &staging,
            false,
            &mut |_| {},
        );
        assert_eq!(scx_out.exit, HelperExitKind::Succeeded);
        assert_eq!(scx_out.verb, HelperVerb::Install);

        // 2. Ananicy fails closed cleanly when `ananicy-cpp` is not in Debian APT.
        let no_ananicy_runner = StubRunner(|cmd: &Cmd| {
            assert_eq!(cmd.program, APT_CACHE_BIN);
            Ok(Output {
                code: Some(100),
                stdout: Vec::new(),
                stderr: b"N: Unable to locate package ananicy-cpp\n".to_vec(),
                timed_out: false,
            })
        });
        let ananicy_out = install_curated_ananicy_sync(
            &no_ananicy_runner,
            CpuLevel::V3,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            &staging,
            false,
            &mut |_| {},
        );
        assert!(matches!(ananicy_out.exit, HelperExitKind::Failed { .. }));
        assert!(ananicy_out.stderr.contains("ananicy-cpp"));

        // 3. Hyprland barebones validation rejects empty, Noctalia, and flag smuggling.
        assert!(validate_hyprland_barebones_packages(&[]).is_err());
        assert!(
            validate_hyprland_barebones_packages(&["hyprland".to_owned(), "noctalia".to_owned()])
                .is_err()
        );
        assert!(validate_hyprland_barebones_packages(&["--force-yes".to_owned()]).is_err());

        let barebones_pkgs = vec![
            "hyprland".to_owned(),
            "xdg-desktop-portal-hyprland".to_owned(),
            "kitty".to_owned(),
        ];
        assert!(validate_hyprland_barebones_packages(&barebones_pkgs).is_ok());

        let hypr_runner = StubRunner(|cmd: &Cmd| {
            assert_eq!(cmd.program, PKEXEC_BIN);
            assert!(cmd.args.iter().any(|a| a == "install"));
            assert!(cmd.args.iter().any(|a| a == "hyprland"));
            assert!(!cmd.args.iter().any(|a| a.contains("noctalia")));
            Ok(Output {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });
        let hypr_out =
            install_hyprland_barebones_sync(&hypr_runner, &barebones_pkgs, false, &mut |_| {});
        assert_eq!(hypr_out.exit, HelperExitKind::Succeeded);
        assert_eq!(hypr_out.verb, HelperVerb::Install);

        // Ensure all new ActionRequest variants construct cleanly.
        let _reqs = [
            ActionRequest::InstallCuratedLact,
            ActionRequest::InstallEpicGamesLauncher,
            ActionRequest::InstallCachyosMangohud {
                cpu_level: CpuLevel::V3,
            },
            ActionRequest::InstallCuratedScx {
                cpu_level: CpuLevel::V3,
            },
            ActionRequest::InstallCuratedAnanicy {
                cpu_level: CpuLevel::V3,
            },
            ActionRequest::InstallHyprlandBarebones {
                packages: barebones_pkgs,
            },
        ];

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn curated_epic_games_native_deb_validates_metadata_sha256_and_gate() {
        let staging = temp_dir("curated-epic-flow");
        let deb_payload = b"!<arch>\nsynthetic-epic-games-launcher-deb";

        // 1. Happy path: HTTPS curl -> dpkg-deb Package=epic-games-launcher, Architecture=amd64 -> InstallLocalDeb.
        let ok_runner = StubRunner(|cmd: &Cmd| {
            if cmd.program == CURL_BIN {
                assert!(cmd.args.iter().any(|a| a == EPIC_GAMES_DEB_URL));
                assert!(cmd.args.iter().any(|a| a == "=https"));
                let out_idx = cmd
                    .args
                    .iter()
                    .position(|a| a == "--output")
                    .expect("--output arg");
                let out_path = PathBuf::from(&cmd.args[out_idx + 1]);
                fs::write(&out_path, deb_payload).expect("write epic deb");
                // Simulate Debian's default umask 0002 (group-writable 0664).
                fs::set_permissions(&out_path, fs::Permissions::from_mode(0o664))
                    .expect("set 0664");
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == DPKG_DEB_BIN {
                assert_eq!(cmd.args.first().map(String::as_str), Some("--field"));
                let field = cmd.args.get(2).map(String::as_str).unwrap_or("");
                let val = match field {
                    "Package" => "epic-games-launcher\n",
                    "Architecture" => "amd64\n",
                    other => panic!("unexpected dpkg-deb field: {other}"),
                };
                return Ok(Output {
                    code: Some(0),
                    stdout: val.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == PKEXEC_BIN {
                assert!(cmd.args.iter().any(|a| a == "install-local-deb"));
                let deb_arg = cmd
                    .args
                    .iter()
                    .find(|a| a.ends_with(".deb"))
                    .expect("deb path arg");
                let mode = fs::symlink_metadata(deb_arg)
                    .expect("stat staged deb")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(
                    mode, 0o644,
                    "staged .deb must be 0644 before helper verification"
                );
                let sha_idx = cmd
                    .args
                    .iter()
                    .position(|a| a == "--sha256")
                    .expect("--sha256 arg");
                assert_eq!(cmd.args[sha_idx + 1].len(), 64);
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            panic!("unexpected command: {} {:?}", cmd.program, cmd.args);
        });

        let mut toasts = Vec::new();
        let outcome = install_curated_epic_games_sync(&ok_runner, &staging, false, &mut |m| {
            toasts.push(m);
        });
        assert_eq!(outcome.exit, HelperExitKind::Succeeded);
        assert_eq!(outcome.verb, HelperVerb::InstallLocalDeb);
        assert!(toasts.len() >= 3);

        // 2. Fails closed when Package or Architecture mismatches.
        let bad_meta_runner = StubRunner(|cmd: &Cmd| {
            if cmd.program == CURL_BIN {
                let out_idx = cmd
                    .args
                    .iter()
                    .position(|a| a == "--output")
                    .expect("--output arg");
                fs::write(&cmd.args[out_idx + 1], deb_payload).expect("write bad deb");
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == DPKG_DEB_BIN {
                let field = cmd.args.get(2).map(String::as_str).unwrap_or("");
                let val = if field == "Package" {
                    "wrong-pkg\n"
                } else {
                    "amd64\n"
                };
                return Ok(Output {
                    code: Some(0),
                    stdout: val.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            panic!(
                "must not invoke helper when metadata mismatches: {}",
                cmd.program
            );
        });
        let bad_out =
            install_curated_epic_games_sync(&bad_meta_runner, &staging, false, &mut |_| {});
        assert!(matches!(bad_out.exit, HelperExitKind::Failed { .. }));
        assert!(
            bad_out
                .stderr
                .contains("Unexpected Epic Games Launcher .deb metadata")
        );

        // 3. Refuses symlink .deb paths during inspection.
        let sym_path = staging.join("symlink-epic.deb");
        std::os::unix::fs::symlink(staging.join("epic-games-launcher.deb"), &sym_path)
            .expect("create symlink");
        assert!(inspect_local_deb_package_and_arch(&ok_runner, &sym_path).is_err());

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn cachyos_mangohud_deb_repackaging_remaps_multiarch_rewrites_vulkan_json_and_orders_version() {
        // 1. Version formatting & Debian ordering checks.
        let v = format_cachyos_mangohud_deb_version("0.8.4-1.1").expect("format ver");
        assert_eq!(v, "0.8.4+dfsg.cachyos1.1-1");
        assert_eq!(arch_upstream_base_version("0.8.4-1.1"), "0.8.4");
        assert_eq!(arch_upstream_base_version("0.8.4-1"), "0.8.4");
        assert!(format_cachyos_mangohud_deb_version("bad;ver").is_err());
        assert_eq!(
            debver::compare("0.8.4+dfsg-1+b2", &v),
            Some(std::cmp::Ordering::Less),
            "CachyOS MangoHud version must sort strictly newer than Debian sid 0.8.4+dfsg-1+b2"
        );
        assert_eq!(
            debver::compare(&v, "0.8.5-1"),
            Some(std::cmp::Ordering::Less),
            "CachyOS MangoHud version must sort strictly older than 0.8.5-1"
        );

        // 2. Build 64-bit + 32-bit multiarch .deb and inspect control + payload via real dpkg-deb.
        let root = temp_dir("curated-mangohud-build");
        let root_64 = root.join("root64");
        let root_32 = root.join("root32");
        fs::create_dir_all(root_64.join("usr/bin")).expect("mkdir bin");
        fs::create_dir_all(root_64.join("usr/lib/mangohud")).expect("mkdir lib64");
        fs::create_dir_all(root_64.join("usr/share/vulkan/implicit_layer.d")).expect("mkdir vk64");
        fs::create_dir_all(root_64.join("usr/share/doc/mangohud")).expect("mkdir doc");
        fs::create_dir_all(root_32.join("usr/lib32/mangohud")).expect("mkdir lib32");
        fs::create_dir_all(root_32.join("usr/share/vulkan/implicit_layer.d")).expect("mkdir vk32");

        fs::write(
            root_64.join("usr/bin/mangohud"),
            b"#!/bin/sh\nMANGOHUD_LIB_NAME=\"/usr/\\$LIB/mangohud/libMangoHud_shim.so\"\n",
        )
        .expect("write mangohud");
        fs::write(root_64.join("usr/bin/mangoapp"), b"\x7fELFfake-mangoapp")
            .expect("write mangoapp");
        fs::write(root_64.join("usr/bin/mangohudctl"), b"\x7fELFfake-ctl").expect("write ctl");
        fs::write(root_64.join("usr/bin/mangoplot"), b"#!/usr/bin/python3\n").expect("write plot");
        fs::write(
            root_64.join("usr/lib/mangohud/libMangoHud.so"),
            b"\x7fELF64",
        )
        .expect("write so64");
        fs::write(
            root_64.join("usr/lib/mangohud/libMangoHud_shim.so"),
            b"\x7fELF64shim",
        )
        .expect("write shim64");
        fs::write(
            root_64.join("usr/share/vulkan/implicit_layer.d/MangoHud.x86_64.json"),
            r#"{"layer":{"library_path":"/usr/lib/mangohud/libMangoHud.so"}}"#,
        )
        .expect("write vk64");
        fs::write(
            root_64.join("usr/share/doc/mangohud/MangoHud.conf.example"),
            b"fps\n",
        )
        .expect("write doc");

        fs::write(
            root_32.join("usr/lib32/mangohud/libMangoHud.so"),
            b"\x7fELF32",
        )
        .expect("write so32");
        fs::write(
            root_32.join("usr/lib32/mangohud/libMangoHud_shim.so"),
            b"\x7fELF32shim",
        )
        .expect("write shim32");
        fs::write(
            root_32.join("usr/share/vulkan/implicit_layer.d/MangoHud.x86.json"),
            r#"{"layer":{"library_path":"/usr/lib32/mangohud/libMangoHud.so"}}"#,
        )
        .expect("write vk32");

        let sys_runner = SystemRunner;
        let built = build_cachyos_mangohud_deb(
            &sys_runner,
            &root_64,
            Some(&root_32),
            "0.8.4-1.1",
            true,
            &root.join("out"),
        )
        .expect("build CachyOS mangohud .deb");
        assert!(built.path.is_file());
        assert_eq!(built.sha256.len(), 64);
        assert_eq!(
            built.path.file_name().and_then(|n| n.to_str()),
            Some("mangohud_0.8.4+dfsg.cachyos1.1-1_amd64.deb")
        );

        // Verify control fields via real dpkg-deb.
        let ctrl_out = sys_runner
            .run(&Cmd::parsed(DPKG_DEB_BIN).args(["-f", built.path.to_str().expect("utf8")]))
            .expect("dpkg-deb -f");
        assert!(ctrl_out.success());
        let ctrl = ctrl_out.stdout_text();
        assert!(ctrl.contains("Package: mangohud"));
        assert!(ctrl.contains("Version: 0.8.4+dfsg.cachyos1.1-1"));
        assert!(ctrl.contains("Architecture: amd64"));
        assert!(ctrl.contains("Replaces: mangohud, mangohud:i386"));
        assert!(ctrl.contains("Conflicts: mangohud:i386"));
        assert!(ctrl.contains("libvulkan1"));
        assert!(ctrl.contains("libc6:i386"));

        // Verify remapped multiarch contents and rewritten Vulkan JSON manifests.
        let list_out = sys_runner
            .run(&Cmd::parsed(DPKG_DEB_BIN).args(["-c", built.path.to_str().expect("utf8")]))
            .expect("dpkg-deb -c");
        assert!(list_out.success());
        let listing = list_out.stdout_text();
        assert!(listing.contains("./usr/bin/mangohud"));
        assert!(listing.contains("./usr/lib/x86_64-linux-gnu/mangohud/libMangoHud.so"));
        assert!(listing.contains("./usr/lib/x86_64-linux-gnu/mangohud/libMangoHud_shim.so"));
        assert!(listing.contains("./usr/lib/i386-linux-gnu/mangohud/libMangoHud.so"));
        assert!(listing.contains("./usr/lib/i386-linux-gnu/mangohud/libMangoHud_shim.so"));
        assert!(listing.contains("./usr/share/vulkan/implicit_layer.d/MangoHud.x86_64.json"));
        assert!(listing.contains("./usr/share/vulkan/implicit_layer.d/MangoHud.x86.json"));

        let inspect_dir = root.join("unpacked");
        let ext_out = sys_runner
            .run(&Cmd::parsed(DPKG_DEB_BIN).args([
                "-x",
                built.path.to_str().expect("utf8"),
                inspect_dir.to_str().expect("utf8"),
            ]))
            .expect("dpkg-deb -x");
        assert!(ext_out.success());
        let vk64_text = fs::read_to_string(
            inspect_dir.join("usr/share/vulkan/implicit_layer.d/MangoHud.x86_64.json"),
        )
        .expect("read unpacked vk64");
        assert!(vk64_text.contains("/usr/lib/x86_64-linux-gnu/mangohud/libMangoHud.so"));
        assert!(!vk64_text.contains("/usr/lib/mangohud/"));

        let vk32_text = fs::read_to_string(
            inspect_dir.join("usr/share/vulkan/implicit_layer.d/MangoHud.x86.json"),
        )
        .expect("read unpacked vk32");
        assert!(vk32_text.contains("/usr/lib/i386-linux-gnu/mangohud/libMangoHud.so"));
        assert!(!vk32_text.contains("/usr/lib32/mangohud/"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_norse_limine_bin_deb_verifies_unenrolled_efi_and_isolated_footprint() {
        let root = create_private_temp_staging("test-limine-deb").expect("staging");
        let src = root.join("limine-binary");
        fs::create_dir_all(&src).expect("mkdir src");

        let mut efi_payload = b"MZfake-uefi-header".to_vec();
        efi_payload.extend_from_slice(b"++CONFIG_B2SUM_SIGNATURE++");
        efi_payload.extend_from_slice(&[b'0'; 128]);
        fs::write(src.join("BOOTX64.EFI"), &efi_payload).expect("write efi");
        fs::write(src.join("limine"), b"\x7fELFfake-limine-cli").expect("write cli");
        fs::write(src.join("LICENSE"), b"BSD-2-Clause\n").expect("write license");

        let out_dir = root.join("out");
        let sys_runner = SystemRunner;
        let built = build_norse_limine_bin_deb(&sys_runner, &src, LIMINE_PINNED_VERSION, &out_dir)
            .expect("build norse-limine-bin deb");
        assert_eq!(built.sha256.len(), 64);

        let list_out = sys_runner
            .run(&Cmd::parsed(DPKG_DEB_BIN).args(["-c", built.path.to_str().expect("utf8")]))
            .expect("dpkg-deb -c");
        assert!(list_out.success());
        let listing = list_out.stdout_text();
        assert!(listing.contains("./opt/norse-apps/limine/bin/limine"));
        assert!(listing.contains("./opt/norse-apps/limine/share/BOOTX64.EFI"));
        assert!(listing.contains("./opt/norse-apps/limine/share/LICENSE"));

        // Corrupt the enrollment zeros -> must fail closed.
        let mut enrolled_efi = b"MZfake-uefi-header".to_vec();
        enrolled_efi.extend_from_slice(b"++CONFIG_B2SUM_SIGNATURE++");
        enrolled_efi.extend_from_slice(&[b'a'; 128]);
        fs::write(src.join("BOOTX64.EFI"), &enrolled_efi).expect("write enrolled efi");
        let err = build_norse_limine_bin_deb(&sys_runner, &src, LIMINE_PINNED_VERSION, &out_dir)
            .expect_err("must reject pre-enrolled BOOTX64.EFI");
        assert!(err.contains("Enrollment::Unenrolled"));

        // Unified update probe detects older norse-limine-bin automatically.
        let mut installed = std::collections::BTreeMap::new();
        installed.insert(
            LIMINE_BIN_PACKAGE_NAME.to_owned(),
            "12.10.0-1~norse1".to_owned(),
        );
        let extras = probe_unified_update_extras(&sys_runner, None, &[], &installed, &[], None);
        assert_eq!(
            extras.limine_binary_update.as_deref(),
            Some(LIMINE_PINNED_VERSION)
        );
        assert_eq!(extras.count(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn install_self_update_sync_verifies_sha256_and_invokes_install_local_deb() {
        struct SelfUpdateStubRunner {
            deb_payload: Vec<u8>,
            seen: Mutex<Vec<(String, Vec<String>)>>,
        }

        impl CommandRunner for SelfUpdateStubRunner {
            fn run(&self, cmd: &Cmd) -> io::Result<Output> {
                self.seen
                    .lock()
                    .expect("lock")
                    .push((cmd.program.clone(), cmd.args.clone()));
                if cmd.program == self_update::CURL_BIN {
                    if let Some(idx) = cmd.args.iter().position(|a| a == "--output")
                        && let Some(dest) = cmd.args.get(idx + 1)
                    {
                        fs::write(dest, &self.deb_payload)?;
                    }
                    return Ok(Output {
                        code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        timed_out: false,
                    });
                }
                Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                })
            }
        }

        let staging = temp_dir("self-update-sync");
        let payload = b"!<arch>\nfake-deb-content-for-self-update\n".to_vec();
        let expected_sha = debbuild::sha256_bytes(&payload);
        let release = SelfUpdateRelease {
            tag_name: "v26.12.2".to_owned(),
            version: "26.12.2".to_owned(),
            display_version: "26.12.2".to_owned(),
            prerelease: false,
            html_url: "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2"
                .to_owned(),
            published_at: None,
            deb_asset_name: "debian-update_26.12.2_amd64.deb".to_owned(),
            deb_download_url: "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/debian-update_26.12.2_amd64.deb".to_owned(),
            sha256: expected_sha.clone(),
        };

        // Valid SHA-256 -> downloads via curl and invokes pkexec helper install-local-deb.
        let ok_runner = SelfUpdateStubRunner {
            deb_payload: payload,
            seen: Mutex::new(Vec::new()),
        };
        let outcome = install_self_update_sync(&ok_runner, &release, &staging, false);
        assert_eq!(outcome.exit, HelperExitKind::Succeeded);
        let calls = ok_runner.seen.lock().expect("lock");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, self_update::CURL_BIN);
        assert_eq!(calls[1].0, PKEXEC_BIN);
        assert_eq!(calls[1].1[0], HELPER_BIN);
        assert!(calls[1].1.iter().any(|a| a == "install-local-deb"));
        assert!(calls[1].1.iter().any(|a| a == &expected_sha));

        // Tampered payload -> refuses BEFORE invoking pkexec!
        let bad_runner = SelfUpdateStubRunner {
            deb_payload: b"tampered-bytes".to_vec(),
            seen: Mutex::new(Vec::new()),
        };
        let bad_outcome = install_self_update_sync(&bad_runner, &release, &staging, false);
        assert!(matches!(bad_outcome.exit, HelperExitKind::Failed { .. }));
        let bad_calls = bad_runner.seen.lock().expect("lock");
        assert_eq!(
            bad_calls.len(),
            1,
            "must never invoke pkexec on SHA-256 mismatch"
        );
        assert_eq!(bad_calls[0].0, self_update::CURL_BIN);

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn lact_asset_selection_for_distro_handles_ubuntu_24_26_and_debian_13() {
        let root = temp_dir("lact-distro-detect");
        let mk_profile = |name: &str, os_rel: &str| {
            let dir = root.join(name);
            fs::create_dir_all(dir.join("etc")).expect("mkdir etc");
            fs::write(dir.join("etc/os-release"), os_rel).expect("write os-release");
            DistroProfile::detect(&SysRoot::at(&dir))
        };

        let json_multi = r#"{
            "tag_name": "v0.8.0",
            "assets": [
                {"name": "lact-0.8.0-0.amd64.debian-13.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.8.0/lact-0.8.0-0.amd64.debian-13.deb"},
                {"name": "lact-0.8.0-0.amd64.ubuntu-2404.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.8.0/lact-0.8.0-0.amd64.ubuntu-2404.deb"},
                {"name": "lact-0.8.0-0.amd64.ubuntu-2604.deb", "browser_download_url": "https://github.com/ilya-zlobintsev/LACT/releases/download/v0.8.0/lact-0.8.0-0.amd64.ubuntu-2604.deb"}
            ]
        }"#;

        let u24 = mk_profile(
            "u24",
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        );
        let u2604 = mk_profile(
            "u2604",
            "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\n",
        );
        let u2610 = mk_profile(
            "u2610",
            "ID=ubuntu\nVERSION_ID=\"26.10\"\nVERSION_CODENAME=stonking\n",
        );
        let deb13 = mk_profile(
            "deb13",
            "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
        );

        assert_eq!(
            select_lact_amd64_asset_for_distro(json_multi, &u24)
                .expect("u24")
                .asset_name,
            "lact-0.8.0-0.amd64.ubuntu-2404.deb"
        );
        assert_eq!(
            select_lact_amd64_asset_for_distro(json_multi, &u2604)
                .expect("u2604")
                .asset_name,
            "lact-0.8.0-0.amd64.ubuntu-2604.deb"
        );
        assert_eq!(
            select_lact_amd64_asset_for_distro(json_multi, &u2610)
                .expect("u2610")
                .asset_name,
            "lact-0.8.0-0.amd64.ubuntu-2604.deb"
        );
        assert_eq!(
            select_lact_amd64_asset_for_distro(json_multi, &deb13)
                .expect("deb13")
                .asset_name,
            "lact-0.8.0-0.amd64.debian-13.deb"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hyprland_configs_for_distro_conf_omits_lua_and_suite_cmd_works() {
        let files = render_hyprland_user_configs_for_distro(
            &GpuProfile::Amd,
            &[],
            DistroKind::Ubuntu,
            HyprConfigStyle::Conf,
        )
        .expect("render conf");
        assert!(
            !files.iter().any(|f| f.rel_path.ends_with(".lua")),
            "Conf mode must not emit .lua files"
        );
        let conf = files
            .iter()
            .find(|f| f.rel_path == "hypr/hyprland.conf")
            .expect("hyprland.conf");
        assert!(conf.content.contains("debian-update-cursor.conf"));
        assert!(conf.content.contains("hyprctl setcursor"));
        let fastfetch = files
            .iter()
            .find(|f| f.rel_path == "fastfetch/config.jsonc")
            .expect("fastfetch");
        assert!(fastfetch.content.contains("38;2;233;84;32"));
        assert!(!fastfetch.content.contains("debian-logo"));
        let noctalia = files
            .iter()
            .find(|f| f.rel_path == "noctalia/config.toml")
            .expect("noctalia");
        assert!(noctalia.content.contains("debian-update-ubuntu.svg"));
        assert!(!noctalia.content.contains("debian-logo"));

        let kubuntu_files = render_hyprland_user_configs_for_distro(
            &GpuProfile::Amd,
            &["org.kde.konsole".to_owned(), "kitty".to_owned()],
            DistroKind::Kubuntu,
            HyprConfigStyle::Conf,
        )
        .expect("render kubuntu conf");
        let kubuntu_noctalia = kubuntu_files
            .iter()
            .find(|f| f.rel_path == "noctalia/config.toml")
            .expect("kubuntu noctalia");
        assert!(kubuntu_noctalia.content.contains("org.kde.konsole"));
        assert!(kubuntu_noctalia.content.contains("kubuntu"));

        assert_eq!(
            missing_noctalia_build_packages(|cmd| cmd == "curl"),
            vec!["mmdebstrap", "uidmap"]
        );
        assert!(missing_noctalia_build_packages(|_| true).is_empty());

        let staging = temp_dir("noctalia-suite-cmd");
        let script = staging.join("build-noctalia-deb.sh");
        fs::write(&script, "#!/bin/sh\nexit 0\n").expect("write script");
        let cmd =
            build_noctalia_deb_cmd_for_suite(&script, "5.6.0", &staging, None, Some("resolute"))
                .expect("suite cmd");
        assert!(cmd.args.windows(2).any(|w| w == ["--suite", "resolute"]));
        assert!(
            build_noctalia_deb_cmd_for_suite(&script, "5.6.0", &staging, None, Some("--evil"))
                .is_err()
        );
        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn stage_c1_distro_guards_block_system76_and_cachyos_outside_sid() {
        let staging = temp_dir("c1-guards");
        let pop_root = staging.join("pop-root");
        fs::create_dir_all(pop_root.join("etc")).expect("mkdir etc");
        fs::create_dir_all(pop_root.join("var/lib/dpkg")).expect("mkdir dpkg");
        fs::write(
            pop_root.join("etc/os-release"),
            "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        )
        .expect("write os-release");
        fs::write(
            pop_root.join("var/lib/dpkg/status"),
            "Package: system76-scheduler\nStatus: install ok installed\nVersion: 2.0.0-1\n\n",
        )
        .expect("write dpkg status");
        let pop_profile = DistroProfile::detect(&SysRoot::at(&pop_root));
        assert!(pop_profile.system76_scheduler_present);

        let panic_runner = StubRunner(|cmd: &Cmd| {
            panic!(
                "must refuse before running commands: {} {:?}",
                cmd.program, cmd.args
            );
        });
        let scx_out = install_curated_scx_for_distro_sync(
            &panic_runner,
            &SysRoot::at(&pop_root),
            &pop_profile,
            CpuLevel::V3,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            &staging,
            false,
            &mut |_| {},
        );
        assert!(matches!(scx_out.exit, HelperExitKind::Failed { .. }));
        assert!(scx_out.stderr.contains("system76-scheduler-conflict"));

        let ananicy_out = install_curated_ananicy_for_distro_sync(
            &panic_runner,
            &pop_profile,
            CpuLevel::V3,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            &staging,
            false,
            &mut |_| {},
        );
        assert!(matches!(ananicy_out.exit, HelperExitKind::Failed { .. }));
        assert!(ananicy_out.stderr.contains("system76-scheduler-conflict"));

        // Non-Sid ProtonPlus routes to Flathub --system Flatpak, never CachyOS mirrors.
        let flatpak_runner = StubRunner(|cmd: &Cmd| {
            assert_eq!(cmd.program, "/usr/bin/flatpak");
            assert!(cmd.args.contains(&"com.vysp3r.ProtonPlus".to_owned()));
            Ok(Output {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });
        let pp_out = install_curated_cachyos_app_for_distro_sync(
            &flatpak_runner,
            &pop_profile,
            CachyosCuratedApp::ProtonPlus,
            CpuLevel::V3,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            &staging,
            false,
            &mut |_| {},
        );
        assert_eq!(pp_out.exit, HelperExitKind::Succeeded);

        // Non-Sid MangoHud falls back cleanly to native APT when GitHub release fetch is offline.
        let mh_fallback_runner = StubRunner(|cmd: &Cmd| {
            if cmd.program == CURL_BIN {
                return Ok(Output {
                    code: Some(6),
                    stdout: Vec::new(),
                    stderr: b"offline".to_vec(),
                    timed_out: false,
                });
            }
            if cmd.program == APT_CACHE_BIN {
                return Ok(Output {
                    code: Some(0),
                    stdout: b"Package: mangohud\nVersion: 0.7.2-1\n".to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == DPKG_BIN {
                return Ok(Output {
                    code: Some(0),
                    stdout: b"i386\n".to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == PKEXEC_BIN {
                assert!(cmd.args.contains(&"install".to_owned()));
                assert!(cmd.args.contains(&"mangohud".to_owned()));
                assert!(cmd.args.contains(&"mangohud:i386".to_owned()));
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            panic!("unexpected command: {} {:?}", cmd.program, cmd.args);
        });
        let mh_out = install_curated_mangohud_for_distro_sync(
            &mh_fallback_runner,
            &pop_profile,
            CpuLevel::V3,
            Path::new(DEFAULT_CACHYOS_KEYRING),
            &staging,
            false,
            &mut |_| {},
        );
        assert_eq!(mh_out.exit, HelperExitKind::Succeeded);
        assert_eq!(mh_out.verb, HelperVerb::Install);

        // Probe curated GitHub updates detects newer LACT + Heroic via stub runner and populates UnifiedUpdateExtras::count().
        let mut installed = BTreeMap::new();
        installed.insert("lact".to_owned(), "0.7.4-0".to_owned());
        installed.insert("heroic".to_owned(), "2.15.2".to_owned());
        let cache_file = staging.join("gh-cache.json");
        let gh_runner = StubRunner(|cmd: &Cmd| {
            assert_eq!(cmd.program, CURL_BIN);
            let url = cmd.args.last().map(String::as_str).unwrap_or("");
            let tag = if url.contains("LACT") {
                "v0.8.0"
            } else {
                "v2.16.1"
            };
            Ok(Output {
                code: Some(0),
                stdout: format!("{{\"tag_name\":\"{tag}\"}}").into_bytes(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });
        let found =
            probe_curated_github_updates_with_runner(&gh_runner, &installed, Some(&cache_file));
        assert_eq!(found.len(), 2);
        let extras = UnifiedUpdateExtras {
            curated_app_updates: found,
            ..UnifiedUpdateExtras::default()
        };
        assert_eq!(extras.count(), 2);

        // Noble IsolatedOptBundle installs host universe plumbing and invokes noble opt builder.
        let noble_root = staging.join("noble-root");
        fs::create_dir_all(noble_root.join("etc")).expect("mkdir etc");
        fs::write(
            noble_root.join("etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        )
        .expect("write noble os-release");
        let noble_profile = DistroProfile::detect(&SysRoot::at(&noble_root));
        let noble_stage = staging.join("noble-stage");
        fs::create_dir_all(&noble_stage).expect("mkdir noble-stage");
        let noble_deb =
            noble_stage.join("norse-hyprland-noctalia_0.57.2+noctalia5.6.0-1~noble1_amd64.deb");
        let noble_deb_stub = noble_deb.clone();
        let noble_runner = StubRunner(move |cmd: &Cmd| {
            if cmd.program == BASH_BIN {
                assert!(
                    cmd.args
                        .iter()
                        .any(|a| a.contains("build-noble-hyprland-noctalia-opt.sh"))
                );
                fs::write(&noble_deb_stub, b"!<arch>\nnoble-opt-deb").expect("write noble deb");
                let sha = debbuild::sha256_bytes(b"!<arch>\nnoble-opt-deb");
                return Ok(Output {
                    code: Some(0),
                    stdout: format!(
                        "DEBIAN_UPDATE_NOBLE_HYPRLAND_DEB={}\nDEBIAN_UPDATE_NOBLE_HYPRLAND_SHA256={sha}\n",
                        noble_deb_stub.display()
                    )
                    .into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == PKEXEC_BIN {
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            panic!(
                "unexpected command on Noble flow: {} {:?}",
                cmd.program, cmd.args
            );
        });
        let noble_out = install_hyprland_and_noctalia_for_distro_sync(
            &noble_runner,
            &noble_profile,
            &["hyprland".to_owned()],
            "5.6.0",
            true,
            None,
            &noble_stage,
            false,
            &mut |_| {},
        );
        assert_eq!(noble_out.exit, HelperExitKind::Succeeded);
        assert_eq!(noble_out.verb, HelperVerb::InstallLocalDeb);

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn filter_installed_kernels_for_cachyos_nvidia_suite_excludes_superseded_same_track_keeps_stock()
    {
        let installed = vec![
            KernelRelease::parse("7.3.7-2-cachyos-bore").expect("old bore"),
            KernelRelease::parse("7.3.8+deb14-amd64").expect("stock debian"),
            KernelRelease::parse("6.18.2-2-cachyos-lts").expect("other cachyos track"),
        ];
        let filtered = filter_installed_kernels_for_cachyos_nvidia_suite(
            installed,
            CachyOsTrack::Bore,
            "7.3.8-1",
            Some("7.3.8-1-cachyos-bore"),
        );
        let rels: Vec<&str> = filtered.iter().map(|k| k.release.as_str()).collect();
        assert_eq!(rels, vec!["7.3.8+deb14-amd64", "6.18.2-2-cachyos-lts"]);

        // When only old BORE + Debian stock are present, planning on the filtered list must
        // keep `needs_dkms == true` for Debian stock while never requesting `7.3.7-2-cachyos-bore`.
        let only_bore_and_stock = filter_installed_kernels_for_cachyos_nvidia_suite(
            vec![
                KernelRelease::parse("7.3.7-2-cachyos-bore").expect("old bore"),
                KernelRelease::parse("7.3.8+deb14-amd64").expect("stock debian"),
            ],
            CachyOsTrack::Bore,
            "7.3.8-1",
            Some("7.3.8-1-cachyos-bore"),
        );
        let gpu = PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x2684,
            generation: debian_update_core::nvidia::NvidiaGeneration::ModernOpen,
        };
        let nv_plan = nvidia::plan_approved_nvidia_suite(
            &[gpu],
            CpuLevel::V3,
            "620.0.0",
            &only_bore_and_stock,
            false,
            false,
        )
        .expect("nvidia plan");
        assert!(nv_plan.needs_dkms);
        assert_eq!(nv_plan.kernel_targets.len(), 1);
        assert_eq!(
            nv_plan.kernel_targets[0].kernel_release,
            "7.3.8+deb14-amd64"
        );
    }

    #[test]
    fn compute_unified_stage_ranges_and_proxy_scaling() {
        let single = compute_unified_stage_ranges(true, false, false, false, false);
        assert_eq!(single.step1_apt, Some((0, 99)));
        assert_eq!(single.step2_cachyos, None);

        let four = compute_unified_stage_ranges(true, true, true, false, true);
        let s1 = four.step1_apt.expect("s1");
        let s2 = four.step2_cachyos.expect("s2");
        let s3 = four.step3_noctalia.expect("s3");
        let s45 = four.step4_5_bootloader.expect("s45");
        assert_eq!(s1.0, 0);
        assert_eq!(s1.1, s2.0);
        assert_eq!(s2.1, s3.0);
        assert_eq!(s3.1, s45.0);
        assert_eq!(s45.1, 99);
        assert!(s1.0 < s1.1 && s2.0 < s2.1 && s3.0 < s3.1 && s45.0 < s45.1);

        let (tx, rx) = mpsc::channel();
        let out = run_stage_with_scaled_progress(
            &tx,
            (20, 60),
            Phase::Install,
            "Updating CachyOS BORE kernel",
            |proxy_tx| {
                let _ = proxy_tx.send(ActionEvent::HelperProgress(Event::RunStarted));
                let _ = proxy_tx.send(ActionEvent::HelperProgress(Event::DownloadSpeed {
                    bytes_per_sec: 42_800_000,
                    final_rate: false,
                }));
                let _ = proxy_tx.send(ActionEvent::HelperProgress(Event::Progress {
                    phase: Phase::Download,
                    percent: 50,
                }));
                let _ = proxy_tx.send(ActionEvent::ModalProgress {
                    title: "CachyOS".to_owned(),
                    step: "Staging kernel...".to_owned(),
                    percent: 50,
                    soft_ceiling: 70,
                });
                let _ = proxy_tx.send(ActionEvent::HelperProgress(Event::Progress {
                    phase: Phase::Install,
                    percent: 100,
                }));
                let _ = proxy_tx.send(ActionEvent::HelperProgress(Event::RunFinished(Summary {
                    end: End::Completed,
                    done: 1,
                    failed: 0,
                    skipped: 0,
                })));
                HelperRunOutcome {
                    verb: HelperVerb::ApplyPlan,
                    exit: HelperExitKind::Succeeded,
                    events: Vec::new(),
                    stderr: String::new(),
                }
            },
        );
        assert_eq!(out.exit, HelperExitKind::Succeeded);

        let forwarded: Vec<ActionEvent> = rx.try_iter().collect();
        assert!(
            !forwarded
                .iter()
                .any(|e| matches!(e, ActionEvent::HelperProgress(Event::RunFinished(_)))),
            "intermediate RunFinished must be dropped"
        );
        assert!(
            !forwarded
                .iter()
                .any(|e| matches!(e, ActionEvent::HelperProgress(Event::RunStarted))),
            "RunStarted on non-zero stage range must be dropped"
        );
        assert!(forwarded.iter().any(|e| matches!(
            e,
            ActionEvent::HelperProgress(Event::DownloadSpeed {
                bytes_per_sec: 42_800_000,
                final_rate: false
            })
        )));
        assert!(forwarded.iter().any(|e| matches!(
            e,
            ActionEvent::HelperProgress(Event::Progress {
                phase: Phase::Download,
                percent: 40
            })
        )));
        assert!(forwarded.iter().any(|e| matches!(
            e,
            ActionEvent::HelperProgress(Event::Progress {
                phase: Phase::Install,
                percent: 60
            })
        )));
        assert!(forwarded.iter().any(|e| matches!(
            e,
            ActionEvent::UnifiedStageUpdate {
                phase: Phase::Install,
                percent: 40,
                soft_ceiling: Some(48),
                detail: Some(d),
                ..
            } if d == "Staging kernel..."
        )));
        assert!(!ActionEvent::UnifiedStageUpdate {
            phase: Phase::Install,
            label: "x".to_owned(),
            detail: None,
            percent: 50,
            soft_ceiling: Some(70),
        }
        .is_terminal());
    }

    #[test]
    fn parse_ninja_compile_progress_parses_valid_prefixes_only() {
        assert_eq!(parse_ninja_compile_progress("[42/185] Compiling C++ object foo.o"), Some((42, 185)));
        assert_eq!(parse_ninja_compile_progress("  [1/1] Linking target noctalia"), Some((1, 1)));
        assert_eq!(parse_ninja_compile_progress("[0/10] Generating header"), Some((0, 10)));
        assert_eq!(parse_ninja_compile_progress("[11/10] bogus"), None);
        assert_eq!(parse_ninja_compile_progress("[1/0] zero total"), None);
        assert_eq!(parse_ninja_compile_progress("I: installing packages"), None);
        assert_eq!(parse_ninja_compile_progress("Compiling [4/10] mid-line"), None);
    }

    #[test]
    fn pkg_noctalia_fast_path_merges_and_falls_back_cleanly() {
        let staging = temp_dir("pkg-noctalia-fast");
        let trixie_root = staging.join("trixie-root");
        fs::create_dir_all(trixie_root.join("etc")).expect("mkdir etc");
        fs::write(
            trixie_root.join("etc/os-release"),
            "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
        )
        .expect("write os-release");
        let trixie_profile = DistroProfile::detect(&SysRoot::at(&trixie_root));

        let deb1_bytes = b"synthetic-noctalia-deb-payload-1";
        let deb2_bytes = b"synthetic-noctalia-data-deb-payload-2";
        let deb3_bytes = b"synthetic-fonts-noctalia-tabler-payload-3";
        let sha1 = debbuild::sha256_bytes(deb1_bytes);
        let sha2 = debbuild::sha256_bytes(deb2_bytes);
        let sha3 = debbuild::sha256_bytes(deb3_bytes);

        let packages_body = format!(
            "Package: noctalia\n\
             Version: 5.7.0-1\n\
             Architecture: amd64\n\
             Size: {}\n\
             SHA256: {sha1}\n\
             Filename: pool/main/n/noctalia/noctalia_5.7.0-1_amd64.deb\n\
             Depends: libc6 (>= 2.38), noctalia-data (= 5.7.0-1), fonts-noctalia-tabler\n\
             Recommends: xdg-desktop-portal-hyprland\n\n\
             Package: noctalia-data\n\
             Version: 5.7.0-1\n\
             Architecture: all\n\
             Size: {}\n\
             SHA256: {sha2}\n\
             Filename: pool/main/n/noctalia/noctalia-data_5.7.0-1_all.deb\n\n\
             Package: fonts-noctalia-tabler\n\
             Version: 5.7.0-1\n\
             Architecture: all\n\
             Size: {}\n\
             SHA256: {sha3}\n\
             Filename: pool/main/n/noctalia/fonts-noctalia-tabler_5.7.0-1_all.deb\n\n",
            deb1_bytes.len(),
            deb2_bytes.len(),
            deb3_bytes.len(),
        );
        let packages_sha = debbuild::sha256_bytes(packages_body.as_bytes());
        let inrelease_body = format!(
            "Origin: Noctalia\n\
             Suite: trixie\n\
             SHA256:\n \
             {packages_sha} {} Packages\n",
            packages_body.len()
        );

        let merged_deb_bytes = b"merged-noctalia-deb-archive";
        let captured_control = std::sync::Arc::new(Mutex::new(String::new()));
        let captured_control_ref = std::sync::Arc::clone(&captured_control);
        let seen_cmds = std::sync::Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let seen_ref = std::sync::Arc::clone(&seen_cmds);

        let runner = StubRunner(move |cmd: &Cmd| {
            let argv = cmd.argv();
            seen_ref.lock().expect("lock").push(argv.clone());
            if cmd.program == CURL_BIN {
                let out_idx = argv.iter().position(|a| a == "--output").expect("--output");
                let out_path = Path::new(&argv[out_idx + 1]);
                let url = argv.last().expect("url");
                if url.ends_with("/InRelease") {
                    fs::write(out_path, inrelease_body.as_bytes()).expect("write InRelease");
                } else if url.ends_with("/Packages") {
                    fs::write(out_path, packages_body.as_bytes()).expect("write Packages");
                } else if url.ends_with("noctalia_5.7.0-1_amd64.deb") {
                    fs::write(out_path, deb1_bytes).expect("write deb1");
                } else if url.ends_with("noctalia-data_5.7.0-1_all.deb") {
                    fs::write(out_path, deb2_bytes).expect("write deb2");
                } else if url.ends_with("fonts-noctalia-tabler_5.7.0-1_all.deb") {
                    fs::write(out_path, deb3_bytes).expect("write deb3");
                } else {
                    panic!("unexpected curl url: {url}");
                }
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            if cmd.program == DPKG_DEB_BIN {
                if argv.get(1).map(String::as_str) == Some("-x") {
                    let root = Path::new(argv.last().expect("root"));
                    fs::create_dir_all(root.join("usr/bin")).expect("mkdir usr/bin");
                    return Ok(Output {
                        code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        timed_out: false,
                    });
                }
                if argv.get(1).map(String::as_str) == Some("--root-owner-group") {
                    let root = Path::new(&argv[4]);
                    let out_deb = Path::new(&argv[5]);
                    let ctrl = fs::read_to_string(root.join("DEBIAN/control")).expect("read control");
                    *captured_control_ref.lock().expect("lock") = ctrl;
                    fs::write(out_deb, merged_deb_bytes).expect("write merged deb");
                    return Ok(Output {
                        code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        timed_out: false,
                    });
                }
            }
            Ok(Output {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });

        let (tx, rx) = mpsc::channel();
        let out = install_hyprland_and_noctalia_for_distro_with_progress(
            &runner,
            &trixie_profile,
            &[],
            "5.7.0",
            true,
            None,
            &staging,
            false,
            Some(&tx),
            false,
            &mut |_| {},
        );
        assert_eq!(out.exit, HelperExitKind::Succeeded);
        let ctrl = captured_control.lock().expect("lock").clone();
        assert!(ctrl.contains("Package: noctalia\n"));
        assert!(ctrl.contains("Version: 5.7.0-1~norse1\n"));
        assert!(ctrl.contains("Provides: notification-daemon\n"));
        assert!(ctrl.contains("Recommends: xdg-desktop-portal-hyprland\n"));
        assert!(!ctrl.contains("noctalia-data"));
        assert!(!ctrl.contains("fonts-noctalia-tabler"));
        assert!(ctrl.contains("libc6 (>= 2.38)"));

        let cmds = seen_cmds.lock().expect("lock");
        assert!(
            !cmds.iter().any(|c| c.first().map(String::as_str) == Some(BASH_BIN)),
            "fast pkg.noctalia.dev path must skip mmdebstrap builder"
        );
        let events: Vec<ActionEvent> = rx.try_iter().collect();
        assert!(events.iter().any(|e| matches!(
            e,
            ActionEvent::HelperProgress(Event::DownloadSpeed { final_rate: false, .. })
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            ActionEvent::HelperProgress(Event::DownloadSpeed { final_rate: true, .. })
        )));

        // Fallback test: when pkg.noctalia.dev does not yet publish requested version, falls back
        // cleanly to build-noctalia-deb.sh.
        let script = staging.join("build-noctalia-deb.sh");
        fs::write(&script, "#!/bin/sh\nexit 0\n").expect("write script");
        let fallback_deb = staging.join("noctalia_5.9.0-1~norse1_amd64.deb");
        let fallback_deb_ref = fallback_deb.clone();
        let fallback_runner = StubRunner(move |cmd: &Cmd| {
            if cmd.program == CURL_BIN {
                return Ok(Output {
                    code: Some(22),
                    stdout: Vec::new(),
                    stderr: b"404 Not Found".to_vec(),
                    timed_out: false,
                });
            }
            if cmd.program == BASH_BIN {
                fs::write(&fallback_deb_ref, b"fallback-deb").expect("write fallback deb");
                let (sha, _) =
                    debbuild::sha256_file(&fallback_deb_ref, 1024 * 1024).expect("hash");
                let out = format!(
                    "DEBIAN_UPDATE_NOCTALIA_DEB={}\nDEBIAN_UPDATE_NOCTALIA_SHA256={}\n",
                    fallback_deb_ref.display(),
                    sha
                );
                return Ok(Output {
                    code: Some(0),
                    stdout: out.into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }
            Ok(Output {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            })
        });
        let mut fallback_msgs = Vec::new();
        let fb_out = install_hyprland_and_noctalia_for_distro_sync(
            &fallback_runner,
            &trixie_profile,
            &[],
            "5.9.0",
            true,
            Some(&script),
            &staging,
            false,
            &mut |m| fallback_msgs.push(m),
        );
        assert_eq!(fb_out.exit, HelperExitKind::Succeeded);
        assert!(fallback_msgs.iter().any(|m| m.contains("falling back to sandboxed mmdebstrap")));

        let _ = fs::remove_dir_all(&staging);
    }

    #[test]
    fn staging_download_speed_watcher_tracks_extensions_and_ignores_unpacked_trees() {
        let staging = temp_dir("speed-watcher");
        fs::create_dir_all(staging.join("src")).expect("mkdir src");
        fs::write(staging.join("src/ignored.pkg.tar.zst"), vec![0u8; 4096]).expect("write ignored");
        assert_eq!(sum_staging_download_bytes(&staging, &[".pkg.tar.zst"], 0), 0);

        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_staging_download_speed_watcher(
            &staging,
            &[".pkg.tar.zst"],
            tx,
            Arc::clone(&stop),
        )
        .expect("watcher handle");

        fs::write(staging.join("linux-cachyos.pkg.tar.zst"), vec![1u8; 65536]).expect("write pkg");
        thread::sleep(Duration::from_millis(450));
        stop.store(true, Ordering::Relaxed);
        handle.join().expect("join watcher");

        let events: Vec<ActionEvent> = rx.try_iter().collect();
        assert!(events.iter().any(|e| matches!(
            e,
            ActionEvent::HelperProgress(Event::DownloadSpeed { final_rate: false, .. })
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            ActionEvent::HelperProgress(Event::DownloadSpeed { final_rate: true, .. })
        )));

        let _ = fs::remove_dir_all(&staging);
    }
}
