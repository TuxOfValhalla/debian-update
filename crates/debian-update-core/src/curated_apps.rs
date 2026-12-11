//! Curated gaming and GPU control application specifications with CachyOS
//! repository parity and zero FrankenDebian base pollution.
//!
//! This module is strictly read-only and passive: it never writes to disk, never
//! modifies `/usr/lib`, `/opt`, or `/etc`, and never executes package-manager
//! commands. Any future installation action remains behind [`CURATED_APPS_APPLY_OPEN`].
//!
//! Isolation model:
//! * Official Debian `main` packages (such as `mangohud` + `mangohud:i386`) use
//!   [`IsolationStrategy::DebianNative`].
//! * Official upstream Debian `.deb` releases (such as `lact` and `heroic`) use
//!   [`IsolationStrategy::VendorPinDeb`] with SHA-256 verification and Footprint Guard.
//! * Stale or unpackaged upstream tools (such as `goverlay` 1.9.4, `lutris`, and
//!   `faugus-launcher`) are isolated under `/opt/norse-apps/<id>` via
//!   [`IsolationStrategy::PrivateOptBundle`] with scoped `/usr/bin/<id>` wrappers
//!   so Debian system Python, GTK, Qt, and shared libraries remain untouched.
//!
//! Note: Experimental `dmem` VRAM boosters (`dmemcg-booster`,
//! `plasma-foreground-booster`, `hyprland-focused-booster`) are excluded from the
//! active catalog until their real-world performance impact is proven. The passive
//! [`DmemCgroupProbe`] / [`probe_dmem_cgroup_support`] helpers remain available for
//! diagnostics and future re-evaluation.

use crate::distro::{DebianBase, DistroKind, DistroProfile, GlibcVersion};
use crate::dpkg::Package;
use crate::private_bundle::{
    BundleFile, ExtraEnvPaths, PrivateBundleError, PrivateBundleSpec,
};
use crate::shield::ShieldVerdict;
use crate::sysroot::SysRoot;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;

/// Master gate for applying curated gaming/GPU application plans.
pub const CURATED_APPS_APPLY_OPEN: bool = true;

/// Standard private bundle root prefix guaranteeing zero Debian base pollution.
pub const PRIVATE_OPT_ROOT: &str = "/opt/norse-apps/";

/// Kernel cgroup v2 controllers file inspected passively for the `dmem` controller.
pub const CGROUP_CONTROLLERS_PATH: &str = "/sys/fs/cgroup/cgroup.controllers";

/// Minimum NVIDIA open kernel driver major version required for kernel `dmem` cgroup VRAM management.
pub const DMEM_NVIDIA_MIN_MAJOR: u32 = 615;

/// How a curated application is delivered on Debian testing/sid without causing FrankenDebian drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IsolationStrategy {
    /// Native package from the official Debian archive (tracked directly by APT/dpkg).
    DebianNative,
    /// Official upstream Debian `.deb` verified by pinned SHA-256 digest and Footprint Guard.
    VendorPinDeb,
    /// Self-contained private bundle under `/opt/norse-apps/<id>` with a scoped `/usr/bin/<id>` wrapper.
    PrivateOptBundle,
    /// Locally built `.deb` compiled in a clean `mmdebstrap` chroot with real `dpkg-shlibdeps`.
    ChrootDeb,
    /// Sandboxed system-wide Flatpak (`flatpak --system`) outside APT.
    SystemFlatpak,
}

impl IsolationStrategy {
    /// Plain English label for this isolation strategy.
    pub const fn label(self) -> &'static str {
        match self {
            IsolationStrategy::DebianNative => "Debian Native (APT)",
            IsolationStrategy::VendorPinDeb => "VendorPin Verified .deb",
            IsolationStrategy::PrivateOptBundle => "Private /opt/norse-apps Bundle",
            IsolationStrategy::ChrootDeb => "Clean Chroot .deb",
            IsolationStrategy::SystemFlatpak => "System Flatpak",
        }
    }
}

impl fmt::Display for IsolationStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Desktop environment or Wayland compositor classification for session-specific tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DesktopKind {
    /// KDE Plasma desktop environment (Wayland or X11).
    KdePlasma,
    /// Hyprland dynamic tiling Wayland compositor.
    Hyprland,
    /// GNOME desktop environment.
    Gnome,
    /// System76 COSMIC desktop environment (`cosmic-comp` / `cosmic-greeter` / Pop!_OS).
    Cosmic,
    /// Any other desktop environment or compositor (XFCE, Sway, Cinnamon, MATE, etc.).
    Other,
}

impl DesktopKind {
    /// Plain English display name for this desktop kind.
    pub const fn label(self) -> &'static str {
        match self {
            DesktopKind::KdePlasma => "KDE Plasma",
            DesktopKind::Hyprland => "Hyprland",
            DesktopKind::Gnome => "GNOME",
            DesktopKind::Cosmic => "COSMIC",
            DesktopKind::Other => "Other Desktop",
        }
    }
}

impl fmt::Display for DesktopKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Visibility gate restricting desktop-specific tools to matching desktop environments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DesktopVisibilityGate {
    /// Visible regardless of desktop environment.
    Always,
    /// Strictly visible only when at least one listed [`DesktopKind`] is present.
    OnlyDesktops(&'static [DesktopKind]),
}

impl DesktopVisibilityGate {
    /// Returns `true` when this gate allows the application to be offered for `desktops`.
    pub fn is_visible_for(self, desktops: &BTreeSet<DesktopKind>) -> bool {
        match self {
            DesktopVisibilityGate::Always => true,
            DesktopVisibilityGate::OnlyDesktops(allowed) => {
                allowed.iter().any(|kind| desktops.contains(kind))
            }
        }
    }
}

/// GPU driver and kernel capability requirement for a curated application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DriverRequirement {
    /// Works with any supported Linux GPU driver.
    Any,
    /// Requires kernel `dmem` cgroup controller in `/sys/fs/cgroup/cgroup.controllers`
    /// AND either `nvidia-open >= 615`, AMD `amdgpu`, or Intel `xe`.
    DmemVramCapable,
}

/// Result of passively probing kernel `dmem` cgroup controller and GPU driver support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmemCgroupProbe {
    /// True when `dmem` is listed as a controller token in `/sys/fs/cgroup/cgroup.controllers`.
    pub kernel_dmem_controller: bool,
    /// True when the active GPU driver supports `dmem` VRAM management (`amdgpu`, `xe`, or `nvidia-open >= 615`).
    pub driver_capable: bool,
    /// Clear plain-English explanation of the GPU driver compatibility assessment.
    pub driver_reason: String,
    /// True only when both `kernel_dmem_controller` and `driver_capable` are true.
    pub eligible: bool,
}

impl DmemCgroupProbe {
    /// Plain-English summary combining kernel `dmem` controller and GPU driver readiness.
    pub fn status_summary(&self) -> String {
        match (self.kernel_dmem_controller, self.driver_capable) {
            (true, true) => format!(
                "Eligible: kernel dmem cgroup controller is active. {}",
                self.driver_reason
            ),
            (false, true) => format!(
                "Not eligible: kernel dmem cgroup controller is absent from {CGROUP_CONTROLLERS_PATH}. {}",
                self.driver_reason
            ),
            (true, false) => format!(
                "Not eligible: kernel dmem cgroup controller is active, but {}",
                self.driver_reason
            ),
            (false, false) => format!(
                "Not eligible: kernel dmem cgroup controller is absent from {CGROUP_CONTROLLERS_PATH}, and {}",
                self.driver_reason
            ),
        }
    }
}

/// Parses `/sys/fs/cgroup/cgroup.controllers` contents and returns `true` iff `dmem`
/// appears as an exact whitespace-delimited controller token.
pub fn parse_cgroup_controllers(contents: &str) -> bool {
    contents.split_whitespace().any(|token| token == "dmem")
}

/// Extracts the leading decimal major version number from a driver version string
/// such as `"615.10"`, `"615.0.1-1"`, or `"595.45.04"`.
fn parse_major_version(version: &str) -> Option<u32> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

/// Evaluates GPU driver compatibility for kernel `dmem` cgroup VRAM management.
///
/// Accepts:
/// * `amdgpu`
/// * Intel `xe`
/// * `nvidia-open` with major version `>= 615`
///
/// Explicitly rejects closed-source proprietary NVIDIA modules, NVIDIA `< 615`,
/// legacy `i915`/`nouveau`/`radeon`, and unknown drivers.
fn evaluate_dmem_driver(
    driver_name: Option<&str>,
    driver_version: Option<&str>,
    nvidia_open: Option<bool>,
) -> (bool, String) {
    let Some(raw_name) = driver_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return (
            false,
            "no supported GPU driver was detected (requires amdgpu, Intel xe, or nvidia-open >= 615)."
                .to_owned(),
        );
    };

    let normalized = raw_name.to_ascii_lowercase();
    match normalized.as_str() {
        "amdgpu" => (
            true,
            "AMD amdgpu kernel driver supports dmem cgroup VRAM management.".to_owned(),
        ),
        "xe" => (
            true,
            "Intel xe kernel driver supports dmem cgroup VRAM management.".to_owned(),
        ),
        "nvidia" | "nvidia-open" | "nvidia_drm" => {
            if nvidia_open == Some(false) {
                return (
                    false,
                    "closed-source proprietary NVIDIA kernel module is not supported; dmem VRAM management requires nvidia-open >= 615."
                        .to_owned(),
                );
            }

            let is_open = nvidia_open == Some(true) || normalized == "nvidia-open";
            if !is_open {
                return (
                    false,
                    "NVIDIA kernel module flavor could not be confirmed as open; dmem VRAM management requires nvidia-open >= 615 (closed-source proprietary modules are unsupported)."
                        .to_owned(),
                );
            }

            let Some(ver_str) = driver_version.map(str::trim).filter(|s| !s.is_empty()) else {
                return (
                    false,
                    "nvidia-open driver version could not be determined; dmem VRAM management requires nvidia-open >= 615."
                        .to_owned(),
                );
            };

            match parse_major_version(ver_str) {
                Some(major) if major >= DMEM_NVIDIA_MIN_MAJOR => (
                    true,
                    format!(
                        "NVIDIA open kernel driver {ver_str} (>= {DMEM_NVIDIA_MIN_MAJOR}) supports dmem cgroup VRAM management."
                    ),
                ),
                Some(major) => (
                    false,
                    format!(
                        "NVIDIA open kernel driver {ver_str} (major {major}) is below the minimum {DMEM_NVIDIA_MIN_MAJOR} required for dmem cgroup VRAM management."
                    ),
                ),
                None => (
                    false,
                    format!(
                        "NVIDIA open kernel driver version '{ver_str}' could not be parsed; dmem VRAM management requires nvidia-open >= {DMEM_NVIDIA_MIN_MAJOR}."
                    ),
                ),
            }
        }
        other => (
            false,
            format!(
                "GPU driver '{other}' does not support kernel dmem cgroup VRAM management (requires amdgpu, Intel xe, or nvidia-open >= {DMEM_NVIDIA_MIN_MAJOR})."
            ),
        ),
    }
}

/// Passively probes kernel `dmem` cgroup controller presence under `root` and checks GPU driver
/// eligibility for `dmemcg-booster` and foreground VRAM boosters.
pub fn probe_dmem_cgroup_support(
    root: &SysRoot,
    driver_name: Option<&str>,
    driver_version: Option<&str>,
    nvidia_open: Option<bool>,
) -> DmemCgroupProbe {
    let kernel_dmem_controller = fs::read_to_string(root.path(CGROUP_CONTROLLERS_PATH))
        .map(|contents| parse_cgroup_controllers(&contents))
        .unwrap_or(false);

    let (driver_capable, driver_reason) =
        evaluate_dmem_driver(driver_name, driver_version, nvidia_open);
    let eligible = kernel_dmem_controller && driver_capable;

    DmemCgroupProbe {
        kernel_dmem_controller,
        driver_capable,
        driver_reason,
        eligible,
    }
}

/// Specification for a curated gaming, GPU control, or VRAM-booster application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CuratedAppSpec {
    /// Stable lowercase kebab-case identifier.
    pub id: &'static str,
    /// Plain English display name.
    pub display_name: &'static str,
    /// Reference CachyOS or AUR package name and parity version.
    pub cachyos_pkg_ref: &'static str,
    /// Comparison note against current Debian testing/sid archive availability.
    pub debian_version_note: &'static str,
    /// Plain English category label.
    pub category_label: &'static str,
    /// Delivery and isolation strategy guaranteeing zero FrankenDebian pollution.
    pub isolation: IsolationStrategy,
    /// Private installation root under `/opt/norse-apps/<id>` when using [`IsolationStrategy::PrivateOptBundle`].
    pub private_opt_prefix: Option<&'static str>,
    /// Wrapper executable path under `/usr/bin/<id>` when using [`IsolationStrategy::PrivateOptBundle`].
    pub wrapper_bin: Option<&'static str>,
    /// Desktop environment visibility gate (strictly omits mismatched desktop boosters).
    pub desktop_gate: DesktopVisibilityGate,
    /// Hardware/kernel driver requirement.
    pub driver_req: DriverRequirement,
    /// Optional systemd unit associated with this application.
    pub systemd_unit: Option<&'static str>,
    /// Optional Debian multiarch (`i386`) companion package name.
    pub multilib_companion: Option<&'static str>,
    /// Explicit note explaining how base Debian libraries remain untouched.
    pub zero_frankendebian_note: &'static str,
    /// Upstream release or package page reference URL.
    pub source_url_hint: &'static str,
    /// Concise plain-English summary.
    pub summary: &'static str,
}

/// Active curated gaming and GPU control application stack with CachyOS parity
/// and zero FrankenDebian base pollution.
///
/// Experimental VRAM boosters (`dmemcg-booster`, `plasma-foreground-booster`,
/// `hyprland-focused-booster`) are intentionally excluded from this active roster
/// until performance impact is proven.
pub const CURATED_GAMING_APPS: &[CuratedAppSpec] = &[
    CuratedAppSpec {
        id: "mangohud",
        display_name: "MangoHud",
        cachyos_pkg_ref: "mangohud (0.8.4)",
        debian_version_note: "Debian sid main provides 0.8.4+dfsg-1+b2 with native upstream parity.",
        category_label: "Gaming Overlay",
        isolation: IsolationStrategy::DebianNative,
        private_opt_prefix: None,
        wrapper_bin: None,
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: None,
        multilib_companion: Some("mangohud:i386"),
        zero_frankendebian_note: "Installed natively from Debian main alongside mangohud:i386 for 32-bit titles; zero third-party repositories or base library modifications.",
        source_url_hint: "https://packages.debian.org/sid/mangohud",
        summary: "Vulkan and OpenGL performance overlay for monitoring frame rates, frametimes, and GPU thermals.",
    },
    CuratedAppSpec {
        id: "goverlay",
        display_name: "GOverlay",
        cachyos_pkg_ref: "goverlay (1.9.4)",
        debian_version_note: "Debian sid ships stale 1.0-1; CachyOS and upstream provide 1.9.4.",
        category_label: "Gaming Overlay",
        isolation: IsolationStrategy::PrivateOptBundle,
        private_opt_prefix: Some("/opt/norse-apps/goverlay"),
        wrapper_bin: Some("/usr/bin/goverlay"),
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: None,
        multilib_companion: None,
        zero_frankendebian_note: "Staged privately under /opt/norse-apps/goverlay with /usr/bin/goverlay scoping private Pascal/Qt libraries and MangoHud/vkBasalt integration; zero Debian base library pollution.",
        source_url_hint: "https://github.com/benjamimgois/goverlay/releases",
        summary: "Graphical configuration utility for MangoHud and vkBasalt Vulkan overlay layers.",
    },
    CuratedAppSpec {
        id: "faugus-launcher",
        display_name: "Faugus Launcher",
        cachyos_pkg_ref: "faugus-launcher (2.5.9)",
        debian_version_note: "Not packaged in Debian main; upstream release 2.5.9 with UMU-Launcher support.",
        category_label: "Game Launcher",
        isolation: IsolationStrategy::PrivateOptBundle,
        private_opt_prefix: Some("/opt/norse-apps/faugus-launcher"),
        wrapper_bin: Some("/usr/bin/faugus-launcher"),
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: None,
        multilib_companion: None,
        zero_frankendebian_note: "Bundled privately under /opt/norse-apps/faugus-launcher (or SHA-256 verified VendorPin _all.deb) with isolated Python site-packages and UMU-Launcher support; never touches Debian system Python.",
        source_url_hint: "https://github.com/Faugus/faugus-launcher/releases",
        summary: "Lightweight graphical launcher for Windows games using UMU-Launcher and Proton.",
    },
    CuratedAppSpec {
        id: "lact",
        display_name: "LACT",
        cachyos_pkg_ref: "lact (0.10.1)",
        debian_version_note: "Not packaged in Debian main; official Debian 13/sid upstream .deb 0.10.1 available.",
        category_label: "GPU Control",
        isolation: IsolationStrategy::VendorPinDeb,
        private_opt_prefix: None,
        wrapper_bin: None,
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: Some("lactd.service"),
        multilib_companion: None,
        zero_frankendebian_note: "Official Debian 13/sid upstream .deb verified by SHA-256 VendorPin and Footprint Guard; manages lactd.service without adding external APT repositories.",
        source_url_hint: "https://github.com/ilya-zlobintsev/LACT/releases",
        summary: "Linux GPU control daemon and graphical interface for fan curves, power limits, and clock tuning.",
    },
    CuratedAppSpec {
        id: "lutris",
        display_name: "Lutris",
        cachyos_pkg_ref: "lutris",
        debian_version_note: "Absent from Debian main (available in Debian contrib if opted in); defaults to isolated /opt/norse-apps/lutris bundle.",
        category_label: "Game Launcher",
        isolation: IsolationStrategy::PrivateOptBundle,
        private_opt_prefix: Some("/opt/norse-apps/lutris"),
        wrapper_bin: Some("/usr/bin/lutris"),
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: None,
        multilib_companion: None,
        zero_frankendebian_note: "Private bundle under /opt/norse-apps/lutris with /usr/bin/lutris wrapper scoping GI_TYPELIB_PATH, LD_LIBRARY_PATH, and PYTHONPATH so Debian system Python and GTK never break.",
        source_url_hint: "https://github.com/lutris/lutris/releases",
        summary: "Open gaming platform for managing Wine, Proton, Steam, GOG, and emulator game libraries.",
    },
    CuratedAppSpec {
        id: "heroic",
        display_name: "Heroic Games Launcher",
        cachyos_pkg_ref: "heroic-games-launcher-bin",
        debian_version_note: "Not packaged in Debian main; official GitHub .deb (SHA-256 verified) with --system Flatpak or AppImage alternative.",
        category_label: "Game Launcher",
        isolation: IsolationStrategy::VendorPinDeb,
        private_opt_prefix: None,
        wrapper_bin: None,
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: None,
        multilib_companion: None,
        zero_frankendebian_note: "Official GitHub .deb verified by SHA-256 VendorPin and Footprint Guard, with --system Flatpak or AppImage alternative; zero external APT repositories.",
        source_url_hint: "https://github.com/Heroic-Games-Launcher/HeroicGamesLauncher/releases",
        summary: "Native launcher for Epic Games, GOG, and Amazon Prime Gaming titles using Wine and Proton.",
    },
    CuratedAppSpec {
        id: "protonplus",
        display_name: "ProtonPlus",
        cachyos_pkg_ref: "protonplus",
        debian_version_note: "Delivered via Flathub --system Flatpak (com.vysp3r.ProtonPlus) or verified AppImage.",
        category_label: "Compatibility Manager",
        isolation: IsolationStrategy::SystemFlatpak,
        private_opt_prefix: None,
        wrapper_bin: None,
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: None,
        multilib_companion: None,
        zero_frankendebian_note: "Sandboxed system Flatpak or user AppImage outside APT; never touches host system libraries.",
        source_url_hint: "https://github.com/Vysp3r/ProtonPlus/releases",
        summary: "Manager for installing and updating Proton, Wine, and compatibility tools.",
    },
    CuratedAppSpec {
        id: "ananicy-cpp",
        display_name: "Ananicy-Cpp + CachyOS rules",
        cachyos_pkg_ref: "ananicy-cpp",
        debian_version_note: "Built locally in a clean host-matched mmdebstrap chroot with dpkg-shlibdeps; blocked on Pop!_OS when system76-scheduler is active.",
        category_label: "Performance",
        isolation: IsolationStrategy::ChrootDeb,
        private_opt_prefix: None,
        wrapper_bin: None,
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: Some("ananicy-cpp.service"),
        multilib_companion: None,
        zero_frankendebian_note: "Packaged with real host shared-library Depends in an isolated mmdebstrap chroot; never installs competing policies alongside Pop!_OS system76-scheduler.",
        source_url_hint: "https://gitlab.com/ananicy-cpp/ananicy-cpp",
        summary: "Daemon that automatically tunes process nice and I/O priority with curated CachyOS rules.",
    },
    CuratedAppSpec {
        id: "scx",
        display_name: "SCX Schedulers",
        cachyos_pkg_ref: "scx-scheds",
        debian_version_note: "Built locally in a clean host-matched mmdebstrap chroot (requires CONFIG_SCHED_CLASS_EXT); blocked on Pop!_OS when system76-scheduler is active.",
        category_label: "Performance",
        isolation: IsolationStrategy::ChrootDeb,
        private_opt_prefix: None,
        wrapper_bin: None,
        desktop_gate: DesktopVisibilityGate::Always,
        driver_req: DriverRequirement::Any,
        systemd_unit: Some("scx_loader.service"),
        multilib_companion: None,
        zero_frankendebian_note: "Compiled against host ABI inside mmdebstrap with dpkg-shlibdeps; blocked on Pop!_OS to avoid conflicts with system76-scheduler.",
        source_url_hint: "https://github.com/sched-ext/scx",
        summary: "BPF sched_ext userspace CPU schedulers for desktop and gaming latency.",
    },
];

/// Returns all static curated gaming/GPU/VRAM-booster specifications.
pub fn curated_gaming_apps() -> &'static [CuratedAppSpec] {
    CURATED_GAMING_APPS
}

/// Looks up one curated gaming/GPU/VRAM-booster specification by its stable `id`.
pub fn find_curated_gaming_app(id: &str) -> Option<&'static CuratedAppSpec> {
    CURATED_GAMING_APPS.iter().find(|spec| spec.id == id)
}

/// Environment-filtered view of a curated application with eligibility and status context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CuratedAppView {
    /// Static application specification.
    pub spec: &'static CuratedAppSpec,
    /// True when hardware and kernel prerequisites are satisfied for this system.
    pub eligible: bool,
    /// Plain-English readiness or prerequisite explanation.
    pub status_note: String,
}

const KDE_PLASMA_PKGS: &[&str] = &[
    "plasma-desktop",
    "plasma-workspace",
    "kde-plasma-desktop",
    "kde-standard",
    "kde-full",
    "kwin-wayland",
    "kwin-x11",
];

const HYPRLAND_PKGS: &[&str] = &["hyprland"];

const GNOME_PKGS: &[&str] = &[
    "gnome-shell",
    "gnome-core",
    "gnome-session",
    "task-gnome-desktop",
];

const COSMIC_PKGS: &[&str] = &[
    "cosmic-session",
    "cosmic-comp",
    "cosmic-greeter",
    "cosmic-panel",
    "xdg-desktop-portal-cosmic",
];

fn classify_desktop_token(raw: &str) -> Option<DesktopKind> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let basename = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let stripped = basename
        .strip_suffix(".desktop")
        .unwrap_or(basename)
        .to_ascii_lowercase();
    if stripped.is_empty() {
        return None;
    }

    if stripped == "kde"
        || stripped == "plasma"
        || stripped == "plasmawayland"
        || stripped == "plasmax11"
        || stripped.starts_with("kde-")
        || stripped.starts_with("plasma-")
        || stripped.starts_with("plasma_")
    {
        Some(DesktopKind::KdePlasma)
    } else if stripped == "hyprland" || stripped.starts_with("hyprland-") {
        Some(DesktopKind::Hyprland)
    } else if stripped == "cosmic"
        || stripped.starts_with("cosmic-")
        || stripped.ends_with("-cosmic")
    {
        Some(DesktopKind::Cosmic)
    } else if stripped == "gnome" || stripped.starts_with("gnome-") || stripped.ends_with("-gnome")
    {
        Some(DesktopKind::Gnome)
    } else {
        Some(DesktopKind::Other)
    }
}

/// Passively detects installed and active desktop environments from `XDG_CURRENT_DESKTOP`,
/// `DESKTOP_SESSION`, and installed Debian packages.
pub fn detect_desktop_environments(
    xdg_current_desktop: Option<&str>,
    desktop_session: Option<&str>,
    installed_pkgs: &[Package],
) -> BTreeSet<DesktopKind> {
    let mut detected = BTreeSet::new();

    if let Some(xdg) = xdg_current_desktop {
        for part in xdg.split(':') {
            if let Some(kind) = classify_desktop_token(part) {
                detected.insert(kind);
            }
        }
    }

    if let Some(session) = desktop_session
        && let Some(kind) = classify_desktop_token(session)
    {
        detected.insert(kind);
    }

    for pkg in installed_pkgs {
        if !pkg.is_installed() {
            continue;
        }
        let name = pkg.name.as_str();
        if KDE_PLASMA_PKGS.contains(&name) {
            detected.insert(DesktopKind::KdePlasma);
        } else if HYPRLAND_PKGS.contains(&name) {
            detected.insert(DesktopKind::Hyprland);
        } else if COSMIC_PKGS.contains(&name) {
            detected.insert(DesktopKind::Cosmic);
        } else if GNOME_PKGS.contains(&name) {
            detected.insert(DesktopKind::Gnome);
        }
    }

    detected
}

/// Returns the curated gaming/GPU/VRAM-booster applications applicable to the detected
/// desktop environment(s) and `dmem` cgroup probe state.
///
/// Desktop-specific boosters (`plasma-foreground-booster` and `hyprland-focused-booster`)
/// are strictly omitted unless their matching [`DesktopKind`] is present in `desktops`.
pub fn curated_apps_for_environment(
    desktops: &BTreeSet<DesktopKind>,
    dmem: &DmemCgroupProbe,
) -> Vec<CuratedAppView> {
    let mut views = Vec::new();

    for spec in CURATED_GAMING_APPS {
        if !spec.desktop_gate.is_visible_for(desktops) {
            continue;
        }

        let (eligible, status_note) = match spec.driver_req {
            DriverRequirement::Any => (
                true,
                format!(
                    "Ready via {} ({})",
                    spec.isolation.label(),
                    spec.debian_version_note
                ),
            ),
            DriverRequirement::DmemVramCapable => (dmem.eligible, dmem.status_summary()),
        };

        views.push(CuratedAppView {
            spec,
            eligible,
            status_note,
        });
    }

    views
}

/// High-level delivery method for MangoHud without third-party PPAs or FrankenDistro drift.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryMethod {
    /// Official Debian Sid `main` multiarch (`mangohud` + `mangohud:i386`), with optional
    /// CachyOS multiarch repack strictly on clean pure Debian Sid.
    DebianSidNativeOrCachyosRepack,
    /// Native archive multiarch (`main`/`universe` `mangohud` + `mangohud:i386`) OR PPA-free
    /// upstream `flightlessmango/MangoHud` GitHub Release packaged into `norse-app-mangohud`
    /// under `/opt/norse-apps/mangohud` via [`crate::private_bundle`] after checking host ELF
    /// `GLIBC_*` ABI compatibility.
    NativeOrPrivateOptGitHub,
    /// Strictly native archive multiarch (`main`/`universe` `mangohud` + `mangohud:i386`).
    NativeArchiveOnly,
}

/// PPA-free upstream GitHub Release `/opt/norse-apps/mangohud/` bundle specification
/// used on Debian 13 (`trixie`), Ubuntu 24.04/26.04/26.10, Linux Mint, and Pop!_OS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MangohudOptBundleSpec {
    /// GitHub `owner/repo` slug (`"flightlessmango/MangoHud"`).
    pub github_repo: &'static str,
    /// GitHub REST API `/releases/latest` endpoint.
    pub releases_api_url: &'static str,
    /// Private bundle Debian package name (`"norse-app-mangohud"`).
    pub bundle_pkg_name: &'static str,
    /// Private installation root (`"/opt/norse-apps/mangohud"`).
    pub opt_prefix: &'static str,
    /// Scoped POSIX wrapper path (`"/usr/bin/mangohud"`).
    pub wrapper_bin: &'static str,
    /// Fallback native APT packages (`["mangohud", "mangohud:i386"]`).
    pub native_fallback_packages: &'static [&'static str],
    /// Whether host ELF `GLIBC_*` (`SHT_GNU_VERDEF`) verification is mandatory before staging.
    pub check_host_glibc_elf: bool,
}

/// Canonical upstream GitHub Release `/opt/norse-apps/mangohud` specification for MangoHud.
pub const MANGOHUD_OPT_BUNDLE_SPEC: MangohudOptBundleSpec = MangohudOptBundleSpec {
    github_repo: "flightlessmango/MangoHud",
    releases_api_url: "https://api.github.com/repos/flightlessmango/MangoHud/releases/latest",
    bundle_pkg_name: "norse-app-mangohud",
    opt_prefix: "/opt/norse-apps/mangohud",
    wrapper_bin: "/usr/bin/mangohud",
    native_fallback_packages: &["mangohud", "mangohud:i386"],
    check_host_glibc_elf: true,
};

/// Distro-aware delivery policy for `mangohud` enforcing native multiarch (`mangohud` +
/// `mangohud:i386`) and PPA-free `/opt/norse-apps/mangohud` GitHub Release isolation, while
/// forbidding Arch/CachyOS binary repackaging outside pure Debian Sid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MangohudDistroPolicy {
    /// Enforced base strategy (`IsolationStrategy::DebianNative` fallback / tracking).
    pub strategy: IsolationStrategy,
    /// Distro-aware delivery method (native-or-`/opt` GitHub Release vs Sid vs native-only).
    pub delivery_method: DeliveryMethod,
    /// PPA-free `flightlessmango/MangoHud` `/opt/norse-apps/mangohud` spec when permitted.
    pub opt_github_bundle: Option<MangohudOptBundleSpec>,
    /// Multiarch APT packages installed (`["mangohud", "mangohud:i386"]`).
    pub packages: &'static [&'static str],
    /// Archive component providing native `mangohud` (`"main"` on Debian-family, `"universe"` on Ubuntu-family).
    pub archive_component: &'static str,
    /// True ONLY on pure Debian Sid where optional CachyOS repackaging is ABI-compatible.
    /// Strictly `false` on Debian 13 Trixie, MX 25, LMDE 7, Mint 27, Ubuntu, and Pop!_OS.
    pub allow_arch_repack: bool,
    /// RustGuard verdict for installing MangoHud on this host profile.
    pub verdict: ShieldVerdict,
    /// Plain-English rationale for the resolved delivery policy.
    pub note: String,
}

/// Native multiarch package pair for MangoHud (64-bit + 32-bit Vulkan/OpenGL games).
pub const MANGOHUD_NATIVE_PACKAGES: &[&str] = &["mangohud", "mangohud:i386"];

/// Returns `true` ONLY when optional Arch/CachyOS binary repackaging of MangoHud is ABI-safe
/// (strictly limited to clean pure Debian Sid). Returns `false` on Debian 13 (Trixie),
/// Debian Testing, MX 25, LMDE 6/7, Devuan, Linux Mint 27, Ubuntu, Pop!_OS, and mixed suites.
#[must_use]
pub const fn mangohud_arch_repack_permitted(profile: &DistroProfile) -> bool {
    matches!(profile.kind, DistroKind::Debian)
        && matches!(profile.base, DebianBase::Sid)
        && !profile.track.is_franken_mixed()
}

/// Checks whether a `flightlessmango/MangoHud` GitHub release binary requiring `required_glibc`
/// is ABI-compatible with the host's detected `libc.so.6` `SHT_GNU_VERDEF` ceiling.
///
/// When `required_glibc` is `Some(req)` and the host reports `max_glibc_amd64 < Some(req)`,
/// callers must fall back to `DebianNative` (`main`/`universe`).
#[must_use]
pub fn mangohud_opt_bundle_compatible_with_host(
    profile: &DistroProfile,
    required_glibc: Option<GlibcVersion>,
) -> bool {
    if profile.track.is_franken_mixed()
        || matches!(profile.kind, DistroKind::UnknownDebianLike)
        || profile.base.is_bookworm()
        || profile.base == DebianBase::UbuntuJammy2204
    {
        return false;
    }
    match (profile.abi.max_glibc_amd64, required_glibc) {
        (Some(host), Some(req)) => host >= req,
        (None, Some(_)) => false,
        _ => true,
    }
}

/// Builds a validated [`PrivateBundleSpec`] for `norse-app-mangohud` under
/// `/opt/norse-apps/mangohud` after checking host ELF `GLIBC_*` ABI compatibility.
pub fn mangohud_private_bundle_spec(
    profile: &DistroProfile,
    version: &str,
    arch: &str,
    required_glibc: Option<GlibcVersion>,
    binaries: Vec<BundleFile>,
    private_libs: Vec<BundleFile>,
) -> Result<PrivateBundleSpec, PrivateBundleError> {
    if !mangohud_opt_bundle_compatible_with_host(profile, required_glibc) {
        return Err(PrivateBundleError::InvalidSpec(format!(
            "host {} ({}) glibc ABI is incompatible with MangoHud GitHub release bundle; use DebianNative fallback",
            profile.kind.display_name(),
            profile.base.slug()
        )));
    }
    Ok(PrivateBundleSpec {
        app_id: "mangohud".to_owned(),
        pkg_name: MANGOHUD_OPT_BUNDLE_SPEC.bundle_pkg_name.to_owned(),
        version: version.to_owned(),
        arch: arch.to_owned(),
        exec_rel_path: "bin/mangohud".to_owned(),
        binaries,
        private_libs,
        extra_env_paths: ExtraEnvPaths::default(),
        systemd_unit_content: None,
        conflicts: Some("mangohud, mangohud:i386".to_owned()),
        replaces: Some("mangohud, mangohud:i386".to_owned()),
        provides: Some("mangohud".to_owned()),
    })
}

/// Resolves the RustGuard-enforced MangoHud packaging policy for `profile`.
///
/// * **Pure Debian Sid:** [`DeliveryMethod::DebianSidNativeOrCachyosRepack`] (`main` +
///   `mangohud:i386` preferred; optional CachyOS repack allowed).
/// * **Debian 13 (Trixie), Testing (Forky), MX 25, LMDE 7, Devuan 6, Ubuntu 24.04/26.04/26.10,
///   Linux Mint, Pop!_OS 24.04+:** [`DeliveryMethod::NativeOrPrivateOptGitHub`] (native
///   `main`/`universe` + `mangohud:i386`, or PPA-free `flightlessmango/MangoHud` GitHub release
///   packaged into `norse-app-mangohud` under `/opt/norse-apps/mangohud` after checking host ELF
///   `GLIBC_*`, never Arch/CachyOS binary repacks).
/// * **Bookworm / LMDE 6 / Devuan 5 / Ubuntu 22.04 Jammy:** [`DeliveryMethod::NativeArchiveOnly`].
#[must_use]
pub fn resolve_mangohud_policy(profile: &DistroProfile) -> MangohudDistroPolicy {
    if profile.track.is_franken_mixed() {
        return MangohudDistroPolicy {
            strategy: IsolationStrategy::DebianNative,
            delivery_method: DeliveryMethod::NativeArchiveOnly,
            opt_github_bundle: None,
            packages: MANGOHUD_NATIVE_PACKAGES,
            archive_component: if profile.kind.is_ubuntu_family() {
                "universe"
            } else {
                "main"
            },
            allow_arch_repack: false,
            verdict: ShieldVerdict::HardBlock {
                block_code: "franken-mixed-sources",
                reason: "Refusing MangoHud package installation while APT sources mix incompatible suites."
                    .to_owned(),
                recommended_alternative: Some(
                    "Resolve mixed APT suites in Software Sources before installing MangoHud.",
                ),
            },
            note: "Blocked on FrankenMixed APT configuration.".to_owned(),
        };
    }

    if matches!(profile.kind, DistroKind::UnknownDebianLike) {
        return MangohudDistroPolicy {
            strategy: IsolationStrategy::DebianNative,
            delivery_method: DeliveryMethod::NativeArchiveOnly,
            opt_github_bundle: None,
            packages: MANGOHUD_NATIVE_PACKAGES,
            archive_component: "main",
            allow_arch_repack: false,
            verdict: ShieldVerdict::HardBlock {
                block_code: "unknown-distro",
                reason: "Unrecognized OS identity; refusing MangoHud installation.".to_owned(),
                recommended_alternative: None,
            },
            note: "Blocked on unrecognized distribution.".to_owned(),
        };
    }

    let archive_component = if profile.kind.is_ubuntu_family() || profile.base.is_ubuntu_base() {
        "universe"
    } else {
        "main"
    };

    let allow_arch_repack = mangohud_arch_repack_permitted(profile);
    if allow_arch_repack {
        return MangohudDistroPolicy {
            strategy: IsolationStrategy::DebianNative,
            delivery_method: DeliveryMethod::DebianSidNativeOrCachyosRepack,
            opt_github_bundle: None,
            packages: MANGOHUD_NATIVE_PACKAGES,
            archive_component,
            allow_arch_repack: true,
            verdict: ShieldVerdict::Allow,
            note: "Debian Sid: native main mangohud + mangohud:i386 is preferred (CachyOS repack optional)."
                .to_owned(),
        };
    }

    let opt_compatible = !profile.base.is_bookworm() && profile.base != DebianBase::UbuntuJammy2204;
    if opt_compatible {
        let note = format!(
            "{} ({}): DebianNative ({archive_component} + mangohud:i386) or PPA-free flightlessmango/MangoHud GitHub release packaged into norse-app-mangohud under /opt/norse-apps/mangohud (checked against host ELF GLIBC_*); Arch/CachyOS binary repack is forbidden.",
            profile.kind.display_name(),
            profile.base.slug()
        );
        return MangohudDistroPolicy {
            strategy: IsolationStrategy::DebianNative,
            delivery_method: DeliveryMethod::NativeOrPrivateOptGitHub,
            opt_github_bundle: Some(MANGOHUD_OPT_BUNDLE_SPEC),
            packages: MANGOHUD_NATIVE_PACKAGES,
            archive_component,
            allow_arch_repack: false,
            verdict: ShieldVerdict::AllowWithNote {
                recipe_hint: Some("mangohud-native-or-opt-github"),
                note: note.clone(),
            },
            note,
        };
    }

    let note = format!(
        "{} ({}): forced to DebianNative ({archive_component} + mangohud:i386); Arch/CachyOS binary repack is forbidden to avoid glibc/libstdc++ skew.",
        profile.kind.display_name(),
        profile.base.slug()
    );
    MangohudDistroPolicy {
        strategy: IsolationStrategy::DebianNative,
        delivery_method: DeliveryMethod::NativeArchiveOnly,
        opt_github_bundle: None,
        packages: MANGOHUD_NATIVE_PACKAGES,
        archive_component,
        allow_arch_repack: false,
        verdict: ShieldVerdict::AllowWithNote {
            recipe_hint: Some("mangohud-debian-native-multilib"),
            note: note.clone(),
        },
        note,
    }
}

/// Asset packaging format for a GitHub-released curated application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CuratedGitHubAssetKind {
    /// Official upstream `.deb` verified via SHA-256 and Footprint Guard.
    VendorDeb,
    /// Official upstream release tarball repackaged into `/opt/norse-apps/<id>` (`norse-app-<id>`).
    PrivateOptTarball,
}

/// Structured GitHub Releases auto-update specification for curated applications,
/// allowing `actions.rs` to probe `/releases/latest` over pinned HTTPS and update
/// installed packages alongside APT and Flatpak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CuratedGitHubUpdateSpec {
    /// Stable curated application identifier.
    pub id: &'static str,
    /// Human-readable display name.
    pub display_name: &'static str,
    /// Primary Debian package name tracked in `/var/lib/dpkg/status`.
    pub installed_pkg_name: &'static str,
    /// Optional native APT fallback package name when installed from distro repositories.
    pub native_apt_pkg_name: Option<&'static str>,
    /// Upstream GitHub `owner/repo`.
    pub github_repo: &'static str,
    /// Pinned GitHub REST API `/releases/latest` URL.
    pub releases_api_url: &'static str,
    /// Asset delivery mechanism (`VendorDeb` or `PrivateOptTarball`).
    pub asset_kind: CuratedGitHubAssetKind,
    /// Substring patterns identifying the amd64 Linux release asset.
    pub asset_match_patterns: &'static [&'static str],
    /// Optional checksum asset hint in the same GitHub release.
    pub checksum_asset_hint: Option<&'static str>,
    /// Allowed HTTPS download hosts.
    pub allowed_hosts: &'static [&'static str],
    /// Maximum permitted download size in bytes.
    pub max_download_bytes: u64,
    /// Private installation root when `asset_kind == PrivateOptTarball`.
    pub private_opt_prefix: Option<&'static str>,
    /// Whether host ELF `GLIBC_*` compatibility must be verified before staging.
    pub check_host_glibc_elf: bool,
    /// Optional systemd unit restarted after an approved upgrade.
    pub systemd_unit: Option<&'static str>,
}

const GITHUB_RELEASE_ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// GitHub Releases auto-update metadata for curated gaming/GPU applications.
pub const CURATED_GITHUB_UPDATE_SPECS: &[CuratedGitHubUpdateSpec] = &[
    CuratedGitHubUpdateSpec {
        id: "mangohud",
        display_name: "MangoHud",
        installed_pkg_name: "norse-app-mangohud",
        native_apt_pkg_name: Some("mangohud"),
        github_repo: "flightlessmango/MangoHud",
        releases_api_url: "https://api.github.com/repos/flightlessmango/MangoHud/releases/latest",
        asset_kind: CuratedGitHubAssetKind::PrivateOptTarball,
        asset_match_patterns: &["MangoHud-", ".tar.gz"],
        checksum_asset_hint: Some(".sha256"),
        allowed_hosts: GITHUB_RELEASE_ALLOWED_HOSTS,
        max_download_bytes: 64 * 1024 * 1024,
        private_opt_prefix: Some("/opt/norse-apps/mangohud"),
        check_host_glibc_elf: true,
        systemd_unit: None,
    },
    CuratedGitHubUpdateSpec {
        id: "lact",
        display_name: "LACT",
        installed_pkg_name: "lact",
        native_apt_pkg_name: None,
        github_repo: "ilya-zlobintsev/LACT",
        releases_api_url: "https://api.github.com/repos/ilya-zlobintsev/LACT/releases/latest",
        asset_kind: CuratedGitHubAssetKind::VendorDeb,
        asset_match_patterns: &["lact-", "amd64.deb"],
        checksum_asset_hint: Some("sha256"),
        allowed_hosts: GITHUB_RELEASE_ALLOWED_HOSTS,
        max_download_bytes: 128 * 1024 * 1024,
        private_opt_prefix: None,
        check_host_glibc_elf: true,
        systemd_unit: Some("lactd.service"),
    },
    CuratedGitHubUpdateSpec {
        id: "heroic",
        display_name: "Heroic Games Launcher",
        installed_pkg_name: "heroic",
        native_apt_pkg_name: None,
        github_repo: "Heroic-Games-Launcher/HeroicGamesLauncher",
        releases_api_url:
            "https://api.github.com/repos/Heroic-Games-Launcher/HeroicGamesLauncher/releases/latest",
        asset_kind: CuratedGitHubAssetKind::VendorDeb,
        asset_match_patterns: &["Heroic-", "linux-amd64.deb"],
        checksum_asset_hint: Some("sha256"),
        allowed_hosts: GITHUB_RELEASE_ALLOWED_HOSTS,
        max_download_bytes: 256 * 1024 * 1024,
        private_opt_prefix: None,
        check_host_glibc_elf: false,
        systemd_unit: None,
    },
    CuratedGitHubUpdateSpec {
        id: "faugus-launcher",
        display_name: "Faugus Launcher",
        installed_pkg_name: "norse-app-faugus-launcher",
        native_apt_pkg_name: Some("faugus-launcher"),
        github_repo: "Faugus/faugus-launcher",
        releases_api_url: "https://api.github.com/repos/Faugus/faugus-launcher/releases/latest",
        asset_kind: CuratedGitHubAssetKind::VendorDeb,
        asset_match_patterns: &["faugus-launcher", "_all.deb"],
        checksum_asset_hint: None,
        allowed_hosts: GITHUB_RELEASE_ALLOWED_HOSTS,
        max_download_bytes: 64 * 1024 * 1024,
        private_opt_prefix: Some("/opt/norse-apps/faugus-launcher"),
        check_host_glibc_elf: false,
        systemd_unit: None,
    },
    CuratedGitHubUpdateSpec {
        id: "lutris",
        display_name: "Lutris",
        installed_pkg_name: "norse-app-lutris",
        native_apt_pkg_name: Some("lutris"),
        github_repo: "lutris/lutris",
        releases_api_url: "https://api.github.com/repos/lutris/lutris/releases/latest",
        asset_kind: CuratedGitHubAssetKind::PrivateOptTarball,
        asset_match_patterns: &["lutris_", ".tar.xz"],
        checksum_asset_hint: None,
        allowed_hosts: GITHUB_RELEASE_ALLOWED_HOSTS,
        max_download_bytes: 64 * 1024 * 1024,
        private_opt_prefix: Some("/opt/norse-apps/lutris"),
        check_host_glibc_elf: false,
        systemd_unit: None,
    },
    CuratedGitHubUpdateSpec {
        id: "goverlay",
        display_name: "GOverlay",
        installed_pkg_name: "norse-app-goverlay",
        native_apt_pkg_name: Some("goverlay"),
        github_repo: "benjamimgois/goverlay",
        releases_api_url: "https://api.github.com/repos/benjamimgois/goverlay/releases/latest",
        asset_kind: CuratedGitHubAssetKind::PrivateOptTarball,
        asset_match_patterns: &["goverlay_", ".tar.xz"],
        checksum_asset_hint: None,
        allowed_hosts: GITHUB_RELEASE_ALLOWED_HOSTS,
        max_download_bytes: 64 * 1024 * 1024,
        private_opt_prefix: Some("/opt/norse-apps/goverlay"),
        check_host_glibc_elf: true,
        systemd_unit: None,
    },
];

/// Returns all structured GitHub Release auto-update specifications.
#[must_use]
pub const fn curated_github_update_specs() -> &'static [CuratedGitHubUpdateSpec] {
    CURATED_GITHUB_UPDATE_SPECS
}

/// Looks up a [`CuratedGitHubUpdateSpec`] by curated app `id`.
#[must_use]
pub fn find_curated_github_update_spec(id: &str) -> Option<&'static CuratedGitHubUpdateSpec> {
    CURATED_GITHUB_UPDATE_SPECS.iter().find(|s| s.id == id)
}

/// Returns the LACT upstream `.deb` filename distro tag matching `profile`
/// (`"ubuntu-24.04"`, `"ubuntu-26.04"`, `"debian-13"`, etc.).
#[must_use]
pub const fn lact_github_asset_pattern_for_distro(profile: &DistroProfile) -> &'static str {
    match profile.base {
        DebianBase::Bookworm12 => "debian-12",
        DebianBase::Trixie13 | DebianBase::Forky14 | DebianBase::Sid => "debian-13",
        DebianBase::UbuntuJammy2204 => "ubuntu-22.04",
        DebianBase::UbuntuNoble2404 => "ubuntu-24.04",
        DebianBase::UbuntuInterim25xx => "ubuntu-25.10",
        DebianBase::UbuntuResolute2604 | DebianBase::UbuntuStonking2610 => "ubuntu-26.04",
        DebianBase::Unknown => "debian-13",
    }
}

/// Returns the curated gaming/GPU application views tailored to `profile`, `desktops`, and `dmem`.
///
/// Enforces:
/// * [`resolve_mangohud_policy`] (native multiarch or `/opt/norse-apps/mangohud` GitHub bundle;
///   never Arch/CachyOS binary repacks outside Debian Sid).
/// * `system76-scheduler` conflict protection on Pop!_OS (`ananicy-cpp` and `scx` marked
///   ineligible when `profile.system76_scheduler_present` is true).
/// * Distro-appropriate delivery notes for `protonplus`, `heroic`, `faugus-launcher`,
///   `lutris`, `goverlay`, and `lact` (including non-systemd `/etc/init.d/lactd` adapters).
pub fn curated_apps_for_distro(
    profile: &DistroProfile,
    desktops: &BTreeSet<DesktopKind>,
    dmem: &DmemCgroupProbe,
) -> Vec<CuratedAppView> {
    let mut views = curated_apps_for_environment(desktops, dmem);
    let mh_policy = resolve_mangohud_policy(profile);
    let is_ubuntu = profile.kind.is_ubuntu_family() || profile.base.is_ubuntu_base();
    let base_label = format!("{} ({})", profile.kind.display_name(), profile.base.slug());

    for view in &mut views {
        match view.spec.id {
            "mangohud" => {
                view.eligible = !mh_policy.verdict.is_blocked();
                view.status_note = mh_policy.note.clone();
            }
            "ananicy-cpp" | "scx" if profile.system76_scheduler_present => {
                view.eligible = false;
                view.status_note = format!(
                    "Ineligible on {base_label}: system76-scheduler is active; installing {} causes competing process scheduler policies.",
                    view.spec.id
                );
            }
            "ananicy-cpp" => {
                if !profile.init.is_systemd() {
                    view.status_note = format!(
                        "Ready via {} with non-systemd LSB /etc/init.d/ananicy-cpp adapter ({} init) and CachyOS rules.",
                        view.spec.isolation.label(),
                        profile.init.slug()
                    );
                } else {
                    view.status_note = format!(
                        "Ready for {base_label} via host-matched mmdebstrap chroot .deb with dpkg-shlibdeps and CachyOS rules."
                    );
                }
            }
            "scx" => {
                if !profile.init.is_systemd() {
                    view.status_note = format!(
                        "Ready via {} with non-systemd LSB /etc/init.d/scx-loader adapter ({} init; requires CONFIG_SCHED_CLASS_EXT).",
                        view.spec.isolation.label(),
                        profile.init.slug()
                    );
                } else {
                    view.status_note = format!(
                        "Ready for {base_label} via host-matched mmdebstrap chroot .deb (requires kernel CONFIG_SCHED_CLASS_EXT)."
                    );
                }
            }
            "lact" if !profile.init.is_systemd() => {
                view.status_note = format!(
                    "Ready via {} with non-systemd LSB /etc/init.d/lactd adapter ({} init; zero systemd dependency).",
                    view.spec.isolation.label(),
                    profile.init.slug()
                );
            }
            "lact" => {
                let asset_tag = lact_github_asset_pattern_for_distro(profile);
                view.status_note = format!(
                    "Ready for {base_label} via SHA-256 verified upstream GitHub .deb ({asset_tag}) managing lactd.service without external APT repositories."
                );
            }
            "goverlay" => {
                view.status_note = format!(
                    "Ready for {base_label} via isolated /opt/norse-apps/goverlay GitHub release bundle and scoped /usr/bin/goverlay wrapper (zero system Qt/GTK pollution)."
                );
            }
            "faugus-launcher" => {
                view.status_note = format!(
                    "Ready for {base_label} via SHA-256 verified GitHub _all.deb or isolated /opt/norse-apps/faugus-launcher bundle with UMU-Launcher support."
                );
            }
            "lutris" => {
                let alt_component = if is_ubuntu { "universe" } else { "contrib" };
                view.status_note = format!(
                    "Ready for {base_label} via isolated /opt/norse-apps/lutris bundle (or native {alt_component} package); host Python and GTK remain untouched."
                );
            }
            "heroic" => {
                view.status_note = format!(
                    "Ready for {base_label} via SHA-256 verified official GitHub .deb (or --system Flathub Flatpak / AppImage); zero third-party APT repositories."
                );
            }
            "protonplus" => {
                view.status_note = format!(
                    "Ready for {base_label} via Flathub --system Flatpak (com.vysp3r.ProtonPlus) or verified AppImage; zero host library modifications."
                );
            }
            _ => {}
        }
    }

    views
}

/// Validates that `spec` adheres to the zero-FrankenDebian path isolation invariants.
pub fn validate_no_base_pollution(spec: &CuratedAppSpec) -> Result<(), String> {
    match spec.isolation {
        IsolationStrategy::PrivateOptBundle => {
            let Some(prefix) = spec.private_opt_prefix else {
                return Err(format!(
                    "PrivateOptBundle '{}' is missing private_opt_prefix.",
                    spec.id
                ));
            };
            if !prefix.starts_with(PRIVATE_OPT_ROOT) || prefix.contains("..") {
                return Err(format!(
                    "PrivateOptBundle '{}' prefix '{}' must live under {PRIVATE_OPT_ROOT} without '..'.",
                    spec.id, prefix
                ));
            }
            let Some(wrapper) = spec.wrapper_bin else {
                return Err(format!(
                    "PrivateOptBundle '{}' is missing wrapper_bin.",
                    spec.id
                ));
            };
            if !wrapper.starts_with("/usr/bin/") || wrapper.contains("..") {
                return Err(format!(
                    "PrivateOptBundle '{}' wrapper '{}' must live under /usr/bin/ without '..'.",
                    spec.id, wrapper
                ));
            }
        }
        _ => {
            if let Some(prefix) = spec.private_opt_prefix {
                return Err(format!(
                    "Non-bundle '{}' should not declare private_opt_prefix '{}'.",
                    spec.id, prefix
                ));
            }
        }
    }

    Ok(())
}

/// Renders a POSIX-safe Debian wrapper script for a [`IsolationStrategy::PrivateOptBundle`]
/// application, scoping `LD_LIBRARY_PATH`, `GI_TYPELIB_PATH`, and `PYTHONPATH` to its
/// private `/opt/norse-apps/<id>` prefix so Debian system libraries remain untouched.
pub fn render_private_opt_wrapper(spec: &CuratedAppSpec) -> Option<String> {
    if spec.isolation != IsolationStrategy::PrivateOptBundle {
        return None;
    }
    let prefix = spec.private_opt_prefix?;
    if !prefix.starts_with(PRIVATE_OPT_ROOT) || prefix.contains("..") {
        return None;
    }

    let script = match spec.id {
        "lutris" => format!(
            "#!/bin/sh\n\
             # Managed by debian-update\n\
             # Isolated Lutris bundle wrapper (zero Debian system Python/GTK pollution)\n\
             set -eu\n\
             export LUTRIS_PATH=\"{prefix}\"\n\
             export GI_TYPELIB_PATH=\"{prefix}/lib/girepository-1.0:/usr/lib/x86_64-linux-gnu/girepository-1.0:${{GI_TYPELIB_PATH:-}}\"\n\
             export LD_LIBRARY_PATH=\"{prefix}/lib:${{LD_LIBRARY_PATH:-}}\"\n\
             for sp in \"{prefix}\"/lib/python3.*/site-packages \"{prefix}\"/lib/python3/dist-packages; do\n\
               if [ -d \"$sp\" ]; then\n\
                 export PYTHONPATH=\"$sp:${{PYTHONPATH:-}}\"\n\
               fi\n\
             done\n\
             exec /usr/bin/python3 \"{prefix}/bin/lutris\" \"$@\"\n"
        ),
        "faugus-launcher" => format!(
            "#!/bin/sh\n\
             # Managed by debian-update\n\
             # Isolated Faugus Launcher bundle wrapper with UMU-Launcher support\n\
             set -eu\n\
             export LD_LIBRARY_PATH=\"{prefix}/lib:${{LD_LIBRARY_PATH:-}}\"\n\
             export GI_TYPELIB_PATH=\"{prefix}/lib/girepository-1.0:/usr/lib/x86_64-linux-gnu/girepository-1.0:${{GI_TYPELIB_PATH:-}}\"\n\
             for sp in \"{prefix}\"/lib/python3.*/site-packages \"{prefix}\"/lib/python3/dist-packages; do\n\
               if [ -d \"$sp\" ]; then\n\
                 export PYTHONPATH=\"$sp:${{PYTHONPATH:-}}\"\n\
               fi\n\
             done\n\
             exec /usr/bin/python3 \"{prefix}/bin/faugus-launcher\" \"$@\"\n"
        ),
        "goverlay" => format!(
            "#!/bin/sh\n\
             # Managed by debian-update\n\
             # Isolated GOverlay 1.9.4 bundle wrapper (private Pascal/Qt libs)\n\
             set -eu\n\
             export LD_LIBRARY_PATH=\"{prefix}/lib:${{LD_LIBRARY_PATH:-}}\"\n\
             export QT_PLUGIN_PATH=\"{prefix}/lib/qt6/plugins:${{QT_PLUGIN_PATH:-}}\"\n\
             exec \"{prefix}/bin/goverlay\" \"$@\"\n"
        ),
        other => format!(
            "#!/bin/sh\n\
             # Managed by debian-update\n\
             # Isolated {other} bundle wrapper\n\
             set -eu\n\
             export LD_LIBRARY_PATH=\"{prefix}/lib:${{LD_LIBRARY_PATH:-}}\"\n\
             exec \"{prefix}/bin/{other}\" \"$@\"\n"
        ),
    };

    Some(script)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;

    struct TestRoot {
        _dir: TempDir,
        root: SysRoot,
    }

    impl TestRoot {
        fn new() -> Self {
            let dir = TempDir::new("curated-apps").expect("tempdir");
            let root = SysRoot::at(dir.path());
            Self { _dir: dir, root }
        }

        fn write(&self, system_path: &str, contents: &str) {
            let target = self.root.path(system_path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(target, contents).expect("write test fixture");
        }

        fn sysroot(&self) -> &SysRoot {
            &self.root
        }
    }

    fn installed_pkg(name: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1.0-1".to_owned(),
            arch: "amd64".to_owned(),
            status: "ii ".to_owned(),
            source: name.to_owned(),
        }
    }

    fn removed_pkg(name: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1.0-1".to_owned(),
            arch: "amd64".to_owned(),
            status: "rc ".to_owned(),
            source: name.to_owned(),
        }
    }

    #[test]
    fn gate_is_open() {
        const { assert!(CURATED_APPS_APPLY_OPEN) };
    }

    #[test]
    fn catalog_contains_all_active_packages_with_unique_ids_and_excludes_vram_boosters() {
        let expected_ids = [
            "mangohud",
            "goverlay",
            "faugus-launcher",
            "lact",
            "lutris",
            "heroic",
            "protonplus",
            "ananicy-cpp",
            "scx",
        ];

        assert_eq!(CURATED_GAMING_APPS.len(), expected_ids.len());
        let mut seen = BTreeSet::new();
        for id in expected_ids {
            let spec = find_curated_gaming_app(id).expect("expected curated app id to exist");
            assert!(seen.insert(spec.id), "duplicate id: {}", spec.id);
            assert!(!spec.display_name.is_empty());
            assert!(!spec.cachyos_pkg_ref.is_empty());
            assert!(!spec.debian_version_note.is_empty());
            assert!(!spec.zero_frankendebian_note.is_empty());
            assert!(!spec.summary.is_empty());
        }

        // Experimental VRAM boosters are removed from the active curated roster
        // until performance impact is proven.
        for excluded_id in [
            "dmemcg-booster",
            "plasma-foreground-booster",
            "hyprland-focused-booster",
        ] {
            assert!(
                find_curated_gaming_app(excluded_id).is_none(),
                "VRAM booster '{excluded_id}' must be excluded from active curated gaming catalog"
            );
        }
    }

    #[test]
    fn catalog_matches_requested_isolation_and_companions() {
        let mangohud = find_curated_gaming_app("mangohud").expect("mangohud spec");
        assert_eq!(mangohud.isolation, IsolationStrategy::DebianNative);
        assert_eq!(mangohud.multilib_companion, Some("mangohud:i386"));

        let goverlay = find_curated_gaming_app("goverlay").expect("goverlay spec");
        assert_eq!(goverlay.isolation, IsolationStrategy::PrivateOptBundle);
        assert_eq!(
            goverlay.private_opt_prefix,
            Some("/opt/norse-apps/goverlay")
        );
        assert_eq!(goverlay.wrapper_bin, Some("/usr/bin/goverlay"));

        let faugus = find_curated_gaming_app("faugus-launcher").expect("faugus-launcher spec");
        assert_eq!(faugus.isolation, IsolationStrategy::PrivateOptBundle);
        assert_eq!(
            faugus.private_opt_prefix,
            Some("/opt/norse-apps/faugus-launcher")
        );

        let lact = find_curated_gaming_app("lact").expect("lact spec");
        assert_eq!(lact.isolation, IsolationStrategy::VendorPinDeb);
        assert_eq!(lact.systemd_unit, Some("lactd.service"));

        let lutris = find_curated_gaming_app("lutris").expect("lutris spec");
        assert_eq!(lutris.isolation, IsolationStrategy::PrivateOptBundle);
        assert_eq!(lutris.private_opt_prefix, Some("/opt/norse-apps/lutris"));
        assert_eq!(lutris.wrapper_bin, Some("/usr/bin/lutris"));

        let heroic = find_curated_gaming_app("heroic").expect("heroic spec");
        assert_eq!(heroic.isolation, IsolationStrategy::VendorPinDeb);
    }

    #[test]
    fn zero_base_path_pollution_invariants_hold_for_all_specs() {
        for spec in curated_gaming_apps() {
            assert!(
                validate_no_base_pollution(spec).is_ok(),
                "spec '{}' failed base-pollution check: {:?}",
                spec.id,
                validate_no_base_pollution(spec)
            );
            if let Some(wrapper_script) = render_private_opt_wrapper(spec) {
                let prefix = spec
                    .private_opt_prefix
                    .expect("PrivateOptBundle must have private_opt_prefix");
                assert!(wrapper_script.contains(prefix));
                assert!(!wrapper_script.contains("/usr/lib64"));
                assert!(!wrapper_script.contains("pacman"));
                assert!(!wrapper_script.contains("dnf"));
            }
        }

        let lutris = find_curated_gaming_app("lutris").expect("lutris spec");
        let lutris_wrapper =
            render_private_opt_wrapper(lutris).expect("lutris wrapper must render");
        assert!(lutris_wrapper.contains("GI_TYPELIB_PATH"));
        assert!(lutris_wrapper.contains("LD_LIBRARY_PATH"));
        assert!(lutris_wrapper.contains("PYTHONPATH"));
        assert!(lutris_wrapper.contains("/opt/norse-apps/lutris"));
    }

    #[test]
    fn parse_cgroup_controllers_requires_exact_dmem_token() {
        assert!(parse_cgroup_controllers(
            "cpuset cpu io memory hugetlb pids rdma misc dmem\n"
        ));
        assert!(parse_cgroup_controllers("dmem"));
        assert!(parse_cgroup_controllers("memory\tdmem\tpids"));
        assert!(!parse_cgroup_controllers(
            "cpuset cpu io memory hugetlb pids rdma misc\n"
        ));
        assert!(!parse_cgroup_controllers("dmemcg notdmem dmem2"));
        assert!(!parse_cgroup_controllers(""));
    }

    #[test]
    fn dmem_probe_accepts_amdgpu_and_intel_xe_with_kernel_dmem() {
        let root = TestRoot::new();
        root.write(
            CGROUP_CONTROLLERS_PATH,
            "cpuset cpu io memory pids misc dmem\n",
        );

        let amd = probe_dmem_cgroup_support(root.sysroot(), Some("amdgpu"), Some("6.19"), None);
        assert!(amd.kernel_dmem_controller);
        assert!(amd.driver_capable);
        assert!(amd.eligible);

        let intel_xe = probe_dmem_cgroup_support(root.sysroot(), Some("xe"), Some("6.19"), None);
        assert!(intel_xe.kernel_dmem_controller);
        assert!(intel_xe.driver_capable);
        assert!(intel_xe.eligible);
    }

    #[test]
    fn dmem_probe_enforces_nvidia_open_ge_615_and_rejects_closed_or_old() {
        let root = TestRoot::new();
        root.write(CGROUP_CONTROLLERS_PATH, "cpu io memory dmem\n");

        // nvidia-open 615.01 -> eligible
        let ok_615 =
            probe_dmem_cgroup_support(root.sysroot(), Some("nvidia"), Some("615.01"), Some(true));
        assert!(ok_615.kernel_dmem_controller);
        assert!(ok_615.driver_capable);
        assert!(ok_615.eligible);

        // nvidia-open 620.12 via driver_name="nvidia-open" -> eligible
        let ok_620 =
            probe_dmem_cgroup_support(root.sysroot(), Some("nvidia-open"), Some("620.12"), None);
        assert!(ok_620.driver_capable);
        assert!(ok_620.eligible);

        // nvidia-open < 615 (e.g. 595.45.04) -> rejected
        let old_open = probe_dmem_cgroup_support(
            root.sysroot(),
            Some("nvidia"),
            Some("595.45.04"),
            Some(true),
        );
        assert!(old_open.kernel_dmem_controller);
        assert!(!old_open.driver_capable);
        assert!(!old_open.eligible);
        assert!(old_open.driver_reason.contains("615"));

        // closed-source proprietary NVIDIA >= 615 -> rejected
        let closed =
            probe_dmem_cgroup_support(root.sysroot(), Some("nvidia"), Some("615.10"), Some(false));
        assert!(closed.kernel_dmem_controller);
        assert!(!closed.driver_capable);
        assert!(!closed.eligible);
        assert!(closed.driver_reason.contains("proprietary"));

        // unknown open/closed status with driver_name="nvidia" -> rejected conservatively
        let unknown_flavor =
            probe_dmem_cgroup_support(root.sysroot(), Some("nvidia"), Some("615.10"), None);
        assert!(!unknown_flavor.driver_capable);
        assert!(!unknown_flavor.eligible);
    }

    #[test]
    fn dmem_probe_rejects_when_kernel_dmem_controller_missing() {
        let root = TestRoot::new();
        root.write(CGROUP_CONTROLLERS_PATH, "cpuset cpu io memory pids\n");

        let amd = probe_dmem_cgroup_support(root.sysroot(), Some("amdgpu"), None, None);
        assert!(!amd.kernel_dmem_controller);
        assert!(amd.driver_capable);
        assert!(!amd.eligible);
        assert!(amd.status_summary().contains("absent"));

        // Missing file altogether also fails closed
        let empty_root = TestRoot::new();
        let missing = probe_dmem_cgroup_support(empty_root.sysroot(), Some("amdgpu"), None, None);
        assert!(!missing.kernel_dmem_controller);
        assert!(!missing.eligible);
    }

    #[test]
    fn desktop_detection_handles_env_vars_and_installed_packages() {
        let kde = detect_desktop_environments(Some("KDE"), None, &[]);
        assert!(kde.contains(&DesktopKind::KdePlasma));
        assert!(!kde.contains(&DesktopKind::Hyprland));

        let hypr = detect_desktop_environments(Some("Hyprland"), None, &[]);
        assert!(hypr.contains(&DesktopKind::Hyprland));
        assert!(!hypr.contains(&DesktopKind::KdePlasma));

        let gnome = detect_desktop_environments(Some("ubuntu:GNOME"), None, &[]);
        assert!(gnome.contains(&DesktopKind::Gnome));
        assert!(!gnome.contains(&DesktopKind::KdePlasma));
        assert!(!gnome.contains(&DesktopKind::Hyprland));

        let sway = detect_desktop_environments(
            None,
            Some("/usr/share/wayland-sessions/sway.desktop"),
            &[],
        );
        assert!(sway.contains(&DesktopKind::Other));
        assert!(!sway.contains(&DesktopKind::KdePlasma));
        assert!(!sway.contains(&DesktopKind::Hyprland));

        let cosmic_env = detect_desktop_environments(Some("COSMIC"), None, &[]);
        assert!(cosmic_env.contains(&DesktopKind::Cosmic));
        assert!(!cosmic_env.contains(&DesktopKind::Hyprland));
        assert!(!cosmic_env.contains(&DesktopKind::Gnome));
        assert_eq!(DesktopKind::Cosmic.label(), "COSMIC");

        let cosmic_session = detect_desktop_environments(
            Some("pop:COSMIC"),
            Some("/usr/share/wayland-sessions/cosmic.desktop"),
            &[],
        );
        assert!(cosmic_session.contains(&DesktopKind::Cosmic));

        // Package-based detection ignores removed (`rc `) packages
        let pkgs = vec![
            installed_pkg("plasma-desktop"),
            installed_pkg("hyprland"),
            installed_pkg("cosmic-greeter"),
            removed_pkg("gnome-shell"),
        ];
        let dual = detect_desktop_environments(None, None, &pkgs);
        assert!(dual.contains(&DesktopKind::KdePlasma));
        assert!(dual.contains(&DesktopKind::Hyprland));
        assert!(dual.contains(&DesktopKind::Cosmic));
        assert!(!dual.contains(&DesktopKind::Gnome));
    }

    #[test]
    fn active_catalog_omits_vram_boosters_across_all_desktop_combos() {
        let root = TestRoot::new();
        root.write(CGROUP_CONTROLLERS_PATH, "cpu io memory dmem\n");
        let dmem_ok = probe_dmem_cgroup_support(root.sysroot(), Some("amdgpu"), None, None);

        let combos = [
            BTreeSet::from([DesktopKind::KdePlasma]),
            BTreeSet::from([DesktopKind::Hyprland]),
            BTreeSet::from([DesktopKind::Gnome]),
            BTreeSet::from([DesktopKind::Cosmic]),
            BTreeSet::from([DesktopKind::Other]),
            BTreeSet::new(),
            BTreeSet::from([DesktopKind::KdePlasma, DesktopKind::Hyprland]),
        ];

        for desktops in combos {
            let views = curated_apps_for_environment(&desktops, &dmem_ok);
            let ids: BTreeSet<&str> = views.iter().map(|v| v.spec.id).collect();
            assert!(!ids.contains("dmemcg-booster"));
            assert!(!ids.contains("plasma-foreground-booster"));
            assert!(!ids.contains("hyprland-focused-booster"));
            assert_eq!(views.len(), 9);
        }

        // DesktopVisibilityGate helper itself still gates desktop-specific entries accurately.
        let kde_only = DesktopVisibilityGate::OnlyDesktops(&[DesktopKind::KdePlasma]);
        assert!(kde_only.is_visible_for(&BTreeSet::from([DesktopKind::KdePlasma])));
        assert!(!kde_only.is_visible_for(&BTreeSet::from([DesktopKind::Hyprland])));
        assert!(DesktopVisibilityGate::Always.is_visible_for(&BTreeSet::new()));
    }

    #[test]
    fn dmem_ineligible_does_not_block_active_curated_apps() {
        let root = TestRoot::new();
        root.write(CGROUP_CONTROLLERS_PATH, "cpu io memory\n");
        let dmem_no = probe_dmem_cgroup_support(
            root.sysroot(),
            Some("nvidia"),
            Some("595.45.04"),
            Some(false),
        );

        let kde = BTreeSet::from([DesktopKind::KdePlasma]);
        let views = curated_apps_for_environment(&kde, &dmem_no);
        assert_eq!(views.len(), 9);

        for view in &views {
            assert!(
                view.eligible,
                "expected active app '{}' to remain eligible",
                view.spec.id
            );
        }
    }

    fn detect_apps_test_profile(
        label: &str,
        os_release: &str,
        sources_path: &str,
        sources_content: &str,
        glibc_tag: &str,
        extra_files: &[(&str, &str)],
    ) -> DistroProfile {
        let dir = TempDir::new(label).expect("tempdir");
        let root = SysRoot::at(dir.path());
        for (rel, body) in std::iter::once(&("/etc/os-release", os_release))
            .chain(std::iter::once(&(sources_path, sources_content)))
            .chain(extra_files.iter())
        {
            let p = root.path(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("mkdir");
            }
            fs::write(p, body).expect("write fixture");
        }
        let elf = crate::distro::build_synthetic_elf64_verdef(&["libc.so.6", "GLIBC_2.2.5", glibc_tag]);
        let libc_path = root.path("/usr/lib/x86_64-linux-gnu/libc.so.6");
        fs::create_dir_all(libc_path.parent().expect("parent")).expect("mkdir");
        fs::write(libc_path, elf).expect("write libc");
        fs::create_dir_all(root.path("/run/systemd/system")).expect("mkdir systemd");
        DistroProfile::detect(&root)
    }

    #[test]
    fn mangohud_opt_github_release_and_glibc_check_and_arch_repack_boundary() {
        let sid = detect_apps_test_profile(
            "apps-sid",
            "ID=debian\nVERSION_CODENAME=sid\n",
            "/etc/apt/sources.list.d/debian.sources",
            "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: sid\nComponents: main\n",
            "GLIBC_2.43",
            &[],
        );
        assert!(mangohud_arch_repack_permitted(&sid));
        let sid_policy = resolve_mangohud_policy(&sid);
        assert_eq!(
            sid_policy.delivery_method,
            DeliveryMethod::DebianSidNativeOrCachyosRepack
        );

        for (label, os_rel, src_path, src_body, glibc_tag) in [
            (
                "apps-trixie",
                "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
                "/etc/apt/sources.list.d/debian.sources",
                "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie\nComponents: main\n",
                "GLIBC_2.41",
            ),
            (
                "apps-noble",
                "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
                "/etc/apt/sources.list.d/ubuntu.sources",
                "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\nComponents: main universe\n",
                "GLIBC_2.39",
            ),
            (
                "apps-resolute",
                "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\n",
                "/etc/apt/sources.list.d/ubuntu.sources",
                "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: resolute\nComponents: main universe\n",
                "GLIBC_2.43",
            ),
            (
                "apps-stonking",
                "ID=ubuntu\nVERSION_ID=\"26.10\"\nVERSION_CODENAME=stonking\n",
                "/etc/apt/sources.list.d/ubuntu.sources",
                "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: stonking\nComponents: main universe\n",
                "GLIBC_2.43",
            ),
            (
                "apps-mint",
                "ID=linuxmint\nVERSION_ID=\"27\"\nUBUNTU_CODENAME=resolute\n",
                "/etc/apt/sources.list.d/official-package-repositories.list",
                "deb http://archive.ubuntu.com/ubuntu resolute main universe\n",
                "GLIBC_2.43",
            ),
            (
                "apps-pop",
                "ID=pop\nVERSION_ID=\"24.04\"\nUBUNTU_CODENAME=noble\n",
                "/etc/apt/sources.list.d/system.sources",
                "Types: deb\nURIs: http://apt.pop-os.org/ubuntu\nSuites: noble\nComponents: main universe\n",
                "GLIBC_2.39",
            ),
        ] {
            let prof = detect_apps_test_profile(label, os_rel, src_path, src_body, glibc_tag, &[]);
            assert!(!mangohud_arch_repack_permitted(&prof), "{label}");
            let pol = resolve_mangohud_policy(&prof);
            assert_eq!(
                pol.delivery_method,
                DeliveryMethod::NativeOrPrivateOptGitHub,
                "{label}"
            );
            let bundle = pol.opt_github_bundle.expect("opt github bundle");
            assert_eq!(bundle.github_repo, "flightlessmango/MangoHud");
            assert_eq!(bundle.bundle_pkg_name, "norse-app-mangohud");
            assert_eq!(bundle.opt_prefix, "/opt/norse-apps/mangohud");
            assert!(bundle.check_host_glibc_elf);
        }

        let noble = detect_apps_test_profile(
            "apps-noble-abi",
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\nComponents: main universe\n",
            "GLIBC_2.39",
            &[],
        );
        assert!(mangohud_opt_bundle_compatible_with_host(
            &noble,
            Some(GlibcVersion::new(2, 39))
        ));
        assert!(!mangohud_opt_bundle_compatible_with_host(
            &noble,
            Some(GlibcVersion::new(2, 41))
        ));
        assert!(mangohud_private_bundle_spec(
            &noble,
            "0.8.4-1norse1",
            "amd64",
            Some(GlibcVersion::new(2, 38)),
            Vec::new(),
            Vec::new(),
        )
        .is_ok());
        assert!(mangohud_private_bundle_spec(
            &noble,
            "0.8.4-1norse1",
            "amd64",
            Some(GlibcVersion::new(2, 42)),
            Vec::new(),
            Vec::new(),
        )
        .is_err());

        let staged_spec = mangohud_private_bundle_spec(
            &noble,
            "0.8.4-1norse1",
            "amd64",
            Some(GlibcVersion::new(2, 38)),
            vec![crate::private_bundle::BundleFile {
                install_path: "/opt/norse-apps/mangohud/bin/mangohud".to_owned(),
                contents: b"#!/bin/sh\necho mangohud\n".to_vec(),
                mode: 0o755,
            }],
            Vec::new(),
        )
        .expect("valid mangohud bundle spec");
        assert_eq!(
            staged_spec.conflicts.as_deref(),
            Some("mangohud, mangohud:i386")
        );
        assert_eq!(
            staged_spec.replaces.as_deref(),
            Some("mangohud, mangohud:i386")
        );
        assert_eq!(staged_spec.provides.as_deref(), Some("mangohud"));

        let deb_bytes = crate::private_bundle::stage_private_bundle_deb(
            &staged_spec,
            &crate::private_bundle::FootprintIndex::new(),
        )
        .expect("stage mangohud private deb");
        let deb_text = String::from_utf8_lossy(&deb_bytes);
        assert!(deb_text.contains("Conflicts: mangohud, mangohud:i386\n"));
        assert!(deb_text.contains("Replaces: mangohud, mangohud:i386\n"));
        assert!(deb_text.contains("Provides: mangohud\n"));
    }

    #[test]
    fn github_update_specs_and_popos_scheduler_and_status_notes() {
        for expected in [
            "mangohud",
            "lact",
            "heroic",
            "faugus-launcher",
            "lutris",
            "goverlay",
        ] {
            let spec = find_curated_github_update_spec(expected).expect("github update spec");
            assert!(spec.releases_api_url.starts_with("https://api.github.com/repos/"));
            assert!(!spec.asset_match_patterns.is_empty());
        }
        assert_eq!(curated_github_update_specs().len(), 6);

        let pop_noble = detect_apps_test_profile(
            "apps-pop-sched",
            "ID=pop\nVERSION_ID=\"24.04\"\nUBUNTU_CODENAME=noble\n",
            "/etc/apt/sources.list.d/system.sources",
            "Types: deb\nURIs: http://apt.pop-os.org/ubuntu\nSuites: noble\nComponents: main universe\n",
            "GLIBC_2.39",
            &[
                ("/etc/kernelstub/configuration", "{\"user\":{}}\n"),
                (
                    "/var/lib/dpkg/status",
                    "Package: system76-scheduler\nStatus: install ok installed\nVersion: 1.0\n\n",
                ),
            ],
        );
        let root = TestRoot::new();
        let dmem = probe_dmem_cgroup_support(root.sysroot(), Some("amdgpu"), None, None);
        let views = curated_apps_for_distro(&pop_noble, &BTreeSet::new(), &dmem);

        for sched_id in ["ananicy-cpp", "scx"] {
            let v = views.iter().find(|v| v.spec.id == sched_id).expect("sched view");
            assert!(!v.eligible, "{sched_id} must be ineligible on Pop!_OS");
            assert!(v.status_note.contains("system76-scheduler"));
        }

        for id in [
            "protonplus",
            "heroic",
            "faugus-launcher",
            "lutris",
            "goverlay",
            "lact",
            "mangohud",
        ] {
            let v = views.iter().find(|v| v.spec.id == id).expect("app view");
            assert!(v.eligible, "{id} should remain eligible");
            assert!(
                !v.status_note.contains("CachyOS binary repack is recommended"),
                "must not recommend Arch repack outside Sid: {}",
                v.status_note
            );
        }
        let lact = views.iter().find(|v| v.spec.id == "lact").expect("lact");
        assert!(lact.status_note.contains("ubuntu-24.04"));
    }
}
