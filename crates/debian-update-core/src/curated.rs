//! Curated application catalog, DaVinci Resolve setup planning, and Hyprland
//! readiness & critical-app guard (`docs/PROJECT_PLAN_2.0.md` §4.5, D50, D51, D53, D58, D59).
//!
//! This module is strictly read-only and performs pure validation and planning:
//! it never writes to `/opt`, `/etc`, or `$HOME`, never changes file permissions,
//! and never spawns processes. Applying any curated installation stays behind
//! [`CURATED_INSTALL_OPEN`] until a real drill has passed.

use crate::curated_apps::DesktopKind;
use crate::distro::{DebianBase, DistroKind, DistroProfile, InitKind};
use crate::dpkg::Package;
use crate::extrepo::{VendorPin, validate_pin};
use crate::noctalia_sync::{
    NoctaliaAptRepoSpec, noctalia_apt_repo_for_distro,
};
use crate::shield::{
    NonSystemdServiceScriptWrite, PermitKind, PermittedFs, ShieldRefusal, ShieldVerdict,
    evaluate_shield,
};
use crate::sysroot::SysRoot;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Master gate for curated application installation actions (plan §3.4, §4.5).
pub const CURATED_INSTALL_OPEN: bool = true;

/// Marker line placed at the top of managed `.conf`/`.toml`/shell drop-in files rendered by this module.
pub const MANAGED_HEADER: &str = "# Managed by debian-update";

/// Marker line placed at the top of managed Lua files rendered by this module.
pub const MANAGED_HEADER_LUA: &str = "-- Managed by debian-update";

/// Marker line placed at the top of managed JSONC files (such as Fastfetch) rendered by this module.
pub const MANAGED_HEADER_JSONC: &str = "// Managed by debian-update";

/// Official Debian 256x256 square swirl PNG shipped by `desktop-base`, used for Kitty-protocol Fastfetch.
pub const FASTFETCH_DEBIAN_LOGO_PATH: &str = "/usr/share/desktop-base/debian-logos/logo-256.png";

/// Directory where conflicting bundled DaVinci Resolve GLib libraries are moved reversibly.
pub const RESOLVE_DISABLED_LIBS_DIR: &str = "/opt/resolve/libs/disabled";

/// Dedicated least-privilege system group used for DaVinci Resolve writable state paths.
pub const RESOLVE_GROUP: &str = "resolve";

/// Directory permission mode applied to DaVinci Resolve group-writable directories.
pub const RESOLVE_DIR_MODE: &str = "0750";

/// File permission mode applied to DaVinci Resolve group-writable files.
pub const RESOLVE_FILE_MODE: &str = "0640";

/// Minimum supported DaVinci Resolve major version for the guided Linux setup plan.
const RESOLVE_MIN_MAJOR: u32 = 18;

/// Maximum supported DaVinci Resolve major version for the guided Linux setup plan.
const RESOLVE_MAX_MAJOR: u32 = 25;

/// Preference rank (1–4) for curated application sources on Debian testing/sid (D50).
///
/// Ordered from highest preference and tightest Debian integration ([`SourceRank::Rank1DebianRepo`])
/// to lowest ([`SourceRank::Rank4FlatpakOrAppImage`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceRank {
    /// Rank 1: Official Debian archive package managed directly by APT/dpkg.
    Rank1DebianRepo,
    /// Rank 2: Debian-signed `extrepo` source, pinned vendor `.deb` (`VendorPin`), or
    /// user-downloaded official vendor installer.
    Rank2SignedExtrepoOrVendorPin,
    /// Rank 3: Local `.deb` built from source in a clean `mmdebstrap` chroot with `dpkg-shlibdeps`.
    Rank3LocalChrootDeb,
    /// Rank 4: Flatpak (Flathub) or verified AppImage outside APT.
    Rank4FlatpakOrAppImage,
}

impl SourceRank {
    /// Numeric rank from 1 (most preferred) to 4 (least preferred).
    pub const fn rank_number(self) -> u8 {
        match self {
            SourceRank::Rank1DebianRepo => 1,
            SourceRank::Rank2SignedExtrepoOrVendorPin => 2,
            SourceRank::Rank3LocalChrootDeb => 3,
            SourceRank::Rank4FlatpakOrAppImage => 4,
        }
    }

    /// Plain descriptive English label for this source rank.
    pub const fn label(self) -> &'static str {
        match self {
            SourceRank::Rank1DebianRepo => "Rank 1: Debian repository",
            SourceRank::Rank2SignedExtrepoOrVendorPin => {
                "Rank 2: Signed extrepo or pinned vendor package"
            }
            SourceRank::Rank3LocalChrootDeb => "Rank 3: Local chroot-built Debian package",
            SourceRank::Rank4FlatpakOrAppImage => "Rank 4: Flatpak or AppImage",
        }
    }

    /// Plain descriptive English trust and maintenance note for this source rank.
    pub const fn trust_note(self) -> &'static str {
        match self {
            SourceRank::Rank1DebianRepo => {
                "Signed by Debian archive keys and tracked natively by APT and dpkg for library transitions."
            }
            SourceRank::Rank2SignedExtrepoOrVendorPin => {
                "Verified via Debian extrepo signatures, SHA-256 VendorPin digests, or user-supplied official vendor media."
            }
            SourceRank::Rank3LocalChrootDeb => {
                "Built locally in a clean mmdebstrap chroot with dpkg-shlibdeps so APT protects against soname breaks."
            }
            SourceRank::Rank4FlatpakOrAppImage => {
                "Managed outside APT as a sandboxed Flatpak or verified user-space AppImage."
            }
        }
    }
}

impl fmt::Display for SourceRank {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Functional category of a curated application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CuratedCategory {
    /// Gaming launchers, overlays, and runtime layers.
    Gaming,
    /// Wayland compositors, shells, and desktop environment tools.
    DesktopAndCompositor,
    /// Schedulers and process-priority tuning tools.
    Performance,
    /// Video, audio, and creative production applications.
    Creative,
    /// Hardware control and system utilities.
    System,
}

impl CuratedCategory {
    /// Plain descriptive English label for this category.
    pub const fn label(self) -> &'static str {
        match self {
            CuratedCategory::Gaming => "Gaming",
            CuratedCategory::DesktopAndCompositor => "Desktop and Compositor",
            CuratedCategory::Performance => "Performance",
            CuratedCategory::Creative => "Creative",
            CuratedCategory::System => "System",
        }
    }
}

impl fmt::Display for CuratedCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Static catalog entry for one curated application (D50, D51, D59).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CuratedApp {
    /// Stable lowercase kebab-case identifier.
    pub id: &'static str,
    /// Plain English display name.
    pub name: &'static str,
    /// Short one-line plain English summary.
    pub summary: &'static str,
    /// Functional category.
    pub category: CuratedCategory,
    /// Source preference rank (1–4).
    pub rank: SourceRank,
    /// Plain English description of the upstream source or delivery method.
    pub source_hint: &'static str,
    /// Debian package name, Flatpak ref, or vendor artifact reference.
    pub package_or_ref: &'static str,
    /// Operational and compatibility notes for Debian testing/sid.
    pub notes: &'static str,
}

/// Canonical curated catalog, ordered by [`SourceRank`] ascending and then by `id` ascending.
const CATALOG: &[CuratedApp] = &[
    // Rank 1: Official Debian repositories
    CuratedApp {
        id: "gamemode",
        name: "GameMode",
        summary: "On-demand CPU governor and process priority optimizer for Linux games.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank1DebianRepo,
        source_hint: "Debian main repository",
        package_or_ref: "gamemode",
        notes: "Available directly in Debian testing/sid; wrap launch commands with gamemoderun.",
    },
    CuratedApp {
        id: "gamescope",
        name: "Gamescope",
        summary: "Micro-compositor for upscaling, frame pacing, and HDR game windows.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank1DebianRepo,
        source_hint: "Debian contrib repository",
        package_or_ref: "gamescope",
        notes: "Requires the Debian contrib archive component to be enabled.",
    },
    CuratedApp {
        id: "goverlay",
        name: "GOverlay",
        summary: "Graphical configuration utility for MangoHud and Vulkan overlay layers.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank1DebianRepo,
        source_hint: "Debian main repository",
        package_or_ref: "goverlay",
        notes: "Pairs with mangohud from Debian without requiring third-party repositories.",
    },
    CuratedApp {
        id: "hyprland",
        name: "Hyprland",
        summary: "Dynamic tiling Wayland compositor.",
        category: CuratedCategory::DesktopAndCompositor,
        rank: SourceRank::Rank1DebianRepo,
        source_hint: "Debian main repository",
        package_or_ref: "hyprland",
        notes: "Install alongside hyprlock, xdg-desktop-portal-hyprland, a lifeline terminal, and a polkit agent.",
    },
    CuratedApp {
        id: "hyprland-barebones",
        name: "Hyprland (barebones)",
        summary: "Minimal Debian Hyprland Wayland session without Noctalia.",
        category: CuratedCategory::DesktopAndCompositor,
        rank: SourceRank::Rank1DebianRepo,
        source_hint: "Debian main repository",
        package_or_ref: "hyprland",
        notes: "Installs only the core Debian Hyprland session packages (hyprland, hyprlock, hypridle, hyprpaper, hyprpolkitagent, portals, xwayland, wl-clipboard, kitty) with no Noctalia shell.",
    },
    CuratedApp {
        id: "steam",
        name: "Steam",
        summary: "Valve Steam client installer for Linux and Proton games.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank1DebianRepo,
        source_hint: "Debian non-free repository",
        package_or_ref: "steam-installer",
        notes: "Requires i386 multiarch enabled (dpkg --add-architecture i386) and matching 32-bit NVIDIA or Mesa userspace libraries.",
    },
    // Rank 2: Signed extrepo, pinned vendor .deb, or official user-downloaded vendor media
    CuratedApp {
        id: "davinci-resolve",
        name: "DaVinci Resolve",
        summary: "Professional video editing, color grading, and post-production suite.",
        category: CuratedCategory::Creative,
        rank: SourceRank::Rank2SignedExtrepoOrVendorPin,
        source_hint: "User-downloaded official Blackmagic Design Linux archive",
        package_or_ref: "DaVinci_Resolve_<version>_Linux.zip",
        notes: "Supports Free and Studio user-downloaded archives with reversible GLib library isolation and least-privilege resolve group permissions.",
    },
    CuratedApp {
        id: "epic-games-launcher",
        name: "Epic Games Launcher",
        summary: "Official native Linux Epic Games Store client (preview) for games and Proton.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank2SignedExtrepoOrVendorPin,
        source_hint: "Official Epic Games Linux .deb",
        package_or_ref: "epic-games-launcher",
        notes: "Installs Epic Games' official native amd64 .deb (launcher.epicgames.com) directly via APT with no Flatpak sandbox, so native MangoHud, Proton/GE-Proton, and EAC Linux v2 on compatible kernels work out of the box.",
    },
    CuratedApp {
        id: "faugus-launcher",
        name: "Faugus Launcher",
        summary: "Lightweight graphical launcher for Windows games using UMU and Proton.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank2SignedExtrepoOrVendorPin,
        source_hint: "VendorPin GitHub release (_all.deb)",
        package_or_ref: "faugus-launcher",
        notes: "Verified against pinned SHA-256 digest and size before installation; checked by Footprint Guard.",
    },
    CuratedApp {
        id: "heroic",
        name: "Heroic Games Launcher",
        summary: "Native launcher for Epic Games, GOG, and Amazon Prime Gaming titles using Wine and Proton.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank2SignedExtrepoOrVendorPin,
        source_hint: "VendorPin GitHub release (.deb)",
        package_or_ref: "heroic",
        notes: "Verified against pinned SHA-256 digest and size before installation; checked by Footprint Guard.",
    },
    CuratedApp {
        id: "lact",
        name: "LACT",
        summary: "Linux GPU control daemon and interface for fan curves, power limits, and clocks.",
        category: CuratedCategory::System,
        rank: SourceRank::Rank2SignedExtrepoOrVendorPin,
        source_hint: "VendorPin GitHub release (debian-13.deb)",
        package_or_ref: "lact",
        notes: "Verified against pinned SHA-256 digest and size; manages systemd lactd service after explicit consent.",
    },
    CuratedApp {
        id: "lutris",
        name: "Lutris",
        summary: "Open gaming platform for managing Wine, Proton, Steam, GOG, and emulator game libraries.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank2SignedExtrepoOrVendorPin,
        source_hint: "Isolated /opt/norse-apps/lutris bundle or Debian contrib",
        package_or_ref: "lutris",
        notes: "Isolated under /opt/norse-apps/lutris with a scoped wrapper so Debian system Python and GTK libraries remain untouched.",
    },
    // Rank 3: Local clean-chroot .deb builds
    CuratedApp {
        id: "ananicy-cpp",
        name: "Ananicy-Cpp + CachyOS rules",
        summary: "Daemon that automatically tunes process nice and I/O priority with curated CachyOS rules.",
        category: CuratedCategory::Performance,
        rank: SourceRank::Rank3LocalChrootDeb,
        source_hint: "Local mmdebstrap chroot .deb with dpkg-shlibdeps",
        package_or_ref: "ananicy-cpp",
        notes: "Packaged with real Debian shared-library Depends and CachyOS priority rules so APT guards against soname transitions.",
    },
    CuratedApp {
        id: "mangohud",
        name: "MangoHud",
        summary: "Vulkan and OpenGL performance overlay for monitoring frame rates and thermals.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank3LocalChrootDeb,
        source_hint: "CachyOS + multilib 64/32-bit .deb",
        package_or_ref: "mangohud",
        notes: "Repackaged locally from GPG-verified CachyOS 64-bit mangohud (cachyos-extra-*) and 32-bit lib32-mangohud into Debian multiarch paths (/usr/lib/x86_64-linux-gnu/mangohud and /usr/lib/i386-linux-gnu/mangohud).",
    },
    CuratedApp {
        id: "noctalia",
        name: "Noctalia",
        summary: "Desktop shell designed for Hyprland and Wayland compositors.",
        category: CuratedCategory::DesktopAndCompositor,
        rank: SourceRank::Rank3LocalChrootDeb,
        source_hint: "Local mmdebstrap chroot .deb with dpkg-shlibdeps",
        package_or_ref: "noctalia",
        notes: "Targets Noctalia v5 (C++ and Luau without Qt); built from source into a native .deb with dpkg-shlibdeps.",
    },
    CuratedApp {
        id: "scx",
        name: "SCX Schedulers",
        summary: "BPF sched_ext userspace CPU schedulers for desktop and gaming latency.",
        category: CuratedCategory::Performance,
        rank: SourceRank::Rank3LocalChrootDeb,
        source_hint: "Local mmdebstrap chroot .deb with dpkg-shlibdeps",
        package_or_ref: "scx",
        notes: "Requires a kernel with CONFIG_SCHED_CLASS_EXT enabled, such as a CachyOS kernel.",
    },
    // Rank 4: Flatpak or AppImage
    CuratedApp {
        id: "norse-vecpixel",
        name: "Norse Vecpixel",
        summary: "Modular vector and pixel graphics editor (alpha) by Norse Software.",
        category: CuratedCategory::Creative,
        rank: SourceRank::Rank4FlatpakOrAppImage,
        source_hint: "GitHub Releases AppImage (SHA256SUMS verified)",
        package_or_ref: "no.norsesoftware.norsevecpixel.desktop",
        notes: "Delivered as an unprivileged user AppImage from github.com/Norse-Software/NorseVecPixel (prerelease channel) with SHA256SUMS verification, bundled icon, and desktop integration; never touches system libraries.",
    },
    CuratedApp {
        id: "protonplus",
        name: "ProtonPlus",
        summary: "Manager for installing and updating Proton, Wine, and compatibility tools.",
        category: CuratedCategory::Gaming,
        rank: SourceRank::Rank4FlatpakOrAppImage,
        source_hint: "Flathub Flatpak or verified AppImage (.zsync)",
        package_or_ref: "com.vysp3r.ProtonPlus",
        notes: "Delivered outside APT via Flathub or a verified AppImage; never touches system libraries.",
    },
];

/// Returns the static curated application catalog, ordered by [`SourceRank`] and `id`.
pub fn catalog() -> &'static [CuratedApp] {
    CATALOG
}

/// Looks up a curated application by its stable `id`.
pub fn find_app(id: &str) -> Option<&'static CuratedApp> {
    CATALOG.iter().find(|app| app.id == id)
}

/// Returns all curated applications in the given [`CuratedCategory`].
pub fn catalog_by_category(category: CuratedCategory) -> Vec<&'static CuratedApp> {
    CATALOG
        .iter()
        .filter(|app| app.category == category)
        .collect()
}

/// Distro-aware view of one [`CuratedApp`] entry with adapted archive hints,
/// package names, notes, and RustGuard [`ShieldVerdict`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CuratedEntryView {
    /// Underlying static catalog entry.
    pub app: &'static CuratedApp,
    /// Stable lowercase kebab-case identifier (mirrors `app.id`).
    pub id: &'static str,
    /// Distro-adapted source description (for example `"Ubuntu universe repository"`).
    pub source_hint: String,
    /// Distro-adapted package name or reference (for example `"steam-installer | steam-launcher"`).
    pub package_or_ref: String,
    /// Distro-adapted operational and compatibility notes.
    pub notes: String,
    /// RustGuard Safety Shield verdict from [`crate::shield::allows_curated_app`].
    pub verdict: ShieldVerdict,
    /// Convenience flag: `!verdict.is_blocked()`.
    pub permitted: bool,
}

/// Returns the curated application catalog tailored to `profile`, mapping Debian archive
/// components (`contrib`/`non-free`) to Ubuntu-family equivalents (`universe`/`multiverse`,
/// `steam-installer | steam-launcher`), adapting Hyprland/Noctalia/MangoHud/scheduler notes,
/// and attaching [`crate::shield::allows_curated_app`] verdicts.
#[must_use]
pub fn catalog_for_distro(profile: &DistroProfile) -> Vec<CuratedEntryView> {
    let is_ubuntu = profile.kind.is_ubuntu_family() || profile.base.is_ubuntu_base();
    let is_sid = profile.kind == DistroKind::Debian
        && profile.base == DebianBase::Sid
        && !profile.track.is_franken_mixed();

    CATALOG
        .iter()
        .map(|app| {
            let verdict = crate::shield::allows_curated_app(profile, app.id);
            let permitted = !verdict.is_blocked();

            let (source_hint, package_or_ref, notes) = match app.id {
                "gamemode" if is_ubuntu => (
                    "Ubuntu universe repository".to_owned(),
                    app.package_or_ref.to_owned(),
                    "Available in Ubuntu/Mint universe; wrap launch commands with gamemoderun."
                        .to_owned(),
                ),
                "gamescope" if is_ubuntu => (
                    "Ubuntu universe repository".to_owned(),
                    app.package_or_ref.to_owned(),
                    "Requires the Ubuntu universe archive component to be enabled.".to_owned(),
                ),
                "goverlay" => (
                    if is_ubuntu {
                        "Isolated /opt/norse-apps/goverlay bundle".to_owned()
                    } else {
                        "Isolated /opt/norse-apps/goverlay bundle or Debian main".to_owned()
                    },
                    app.package_or_ref.to_owned(),
                    format!(
                        "Staged from upstream GitHub release under /opt/norse-apps/goverlay with a scoped /usr/bin/goverlay wrapper so {} system Qt/GTK libraries remain untouched.",
                        profile.kind.display_name()
                    ),
                ),
                "steam" if is_ubuntu => (
                    "Ubuntu multiverse repository (or Valve steam-launcher)".to_owned(),
                    "steam-installer | steam-launcher".to_owned(),
                    "Requires i386 multiarch enabled (dpkg --add-architecture i386), Ubuntu multiverse, and matching 32-bit NVIDIA or Mesa userspace libraries."
                        .to_owned(),
                ),
                "mangohud" if is_sid => (
                    "Debian main repository (+ optional CachyOS multiarch .deb)".to_owned(),
                    app.package_or_ref.to_owned(),
                    app.notes.to_owned(),
                ),
                "mangohud" => (
                    if is_ubuntu {
                        "Ubuntu universe (mangohud + mangohud:i386) or /opt/norse-apps/mangohud"
                            .to_owned()
                    } else {
                        "Debian main (mangohud + mangohud:i386) or /opt/norse-apps/mangohud"
                            .to_owned()
                    },
                    app.package_or_ref.to_owned(),
                    format!(
                        "Uses native {} multiarch packages or PPA-free flightlessmango/MangoHud GitHub release packaged into norse-app-mangohud under /opt/norse-apps/mangohud; Arch/CachyOS binary repacks are blocked outside Debian Sid.",
                        if is_ubuntu { "universe" } else { "main" }
                    ),
                ),
                "hyprland" | "hyprland-barebones" | "noctalia" => {
                    if profile.kind == DistroKind::PopOs {
                        (
                            "Blocked on Pop!_OS (COSMIC)".to_owned(),
                            app.package_or_ref.to_owned(),
                            "Pop!_OS manages its desktop via COSMIC (cosmic-greeter / xdg-desktop-portal-cosmic); Hyprland + Noctalia v5 is blocked."
                                .to_owned(),
                        )
                    } else if profile.base.is_bookworm()
                        || matches!(
                            profile.base,
                            DebianBase::UbuntuJammy2204 | DebianBase::UbuntuInterim25xx
                        )
                    {
                        (
                            "Unsupported base (compile yourself or upgrade)".to_owned(),
                            app.package_or_ref.to_owned(),
                            format!(
                                "{} ({}) lacks supported Hyprland + Noctalia v5 packaging; compile yourself or upgrade to Debian 13+, Ubuntu 24.04 LTS+, 26.04 LTS, or 26.10.",
                                profile.kind.display_name(),
                                profile.base.slug()
                            ),
                        )
                    } else if profile.base == DebianBase::UbuntuNoble2404 {
                        (
                            "Isolated /opt/norse-apps/hyprland-noctalia/ bundle + universe plumbing"
                                .to_owned(),
                            if app.id == "hyprland-barebones" {
                                "norse-hyprland-noctalia".to_owned()
                            } else {
                                "norse-hyprland-noctalia".to_owned()
                            },
                            "Delivered under /opt/norse-apps/hyprland-noctalia/ alongside Ubuntu 24.04 universe session plumbing without modifying /usr/lib/."
                                .to_owned(),
                        )
                    } else if profile.base == DebianBase::UbuntuResolute2604 {
                        (
                            if app.id == "noctalia" {
                                "pkg.noctalia.dev (noctalia-resolute.sources) or mmdebstrap resolute"
                                    .to_owned()
                            } else {
                                "Ubuntu resolute universe (hyprland 0.53.3+ds-4, .conf)".to_owned()
                            },
                            app.package_or_ref.to_owned(),
                            if app.id == "noctalia" {
                                "Uses isolated /etc/apt/sources.list.d/noctalia-resolute.sources or clean mmdebstrap resolute .deb."
                                    .to_owned()
                            } else {
                                "Ubuntu 26.04 LTS universe ships Hyprland 0.53.3+ds-4 using classic .conf syntax (pre-Lua); desktop-base is omitted."
                                    .to_owned()
                            },
                        )
                    } else if profile.base == DebianBase::UbuntuStonking2610 {
                        (
                            if app.id == "noctalia" {
                                "pkg.noctalia.dev (noctalia-stonking.sources) or mmdebstrap stonking"
                                    .to_owned()
                            } else {
                                "Ubuntu stonking universe (hyprland 0.56.2+ds-1, Lua)".to_owned()
                            },
                            app.package_or_ref.to_owned(),
                            if app.id == "noctalia" {
                                "Uses isolated /etc/apt/sources.list.d/noctalia-stonking.sources or clean mmdebstrap stonking .deb."
                                    .to_owned()
                            } else {
                                "Ubuntu 26.10 universe ships Hyprland 0.56.2+ds-1 with native Lua configuration; desktop-base is omitted."
                                    .to_owned()
                            },
                        )
                    } else if profile.base == DebianBase::Trixie13 {
                        (
                            if app.id == "noctalia" {
                                "pkg.noctalia.dev (noctalia-trixie.sources) or mmdebstrap trixie"
                                    .to_owned()
                            } else {
                                "Debian trixie-backports (0.55.x, Lua)".to_owned()
                            },
                            app.package_or_ref.to_owned(),
                            if app.id == "noctalia" {
                                "Uses isolated /etc/apt/sources.list.d/noctalia-trixie.sources or clean mmdebstrap trixie .deb."
                                    .to_owned()
                            } else {
                                "Uses -t trixie-backports (0.55.2+ds-1~bpo13+1) with native Lua configuration."
                                    .to_owned()
                            },
                        )
                    } else {
                        (
                            app.source_hint.to_owned(),
                            app.package_or_ref.to_owned(),
                            app.notes.to_owned(),
                        )
                    }
                }
                "ananicy-cpp" | "scx" if profile.system76_scheduler_present => (
                    "Blocked (system76-scheduler active)".to_owned(),
                    app.package_or_ref.to_owned(),
                    format!(
                        "{} runs system76-scheduler; installing {} causes competing process scheduler policies.",
                        profile.kind.display_name(),
                        app.id
                    ),
                ),
                "lutris" if is_ubuntu => (
                    "Isolated /opt/norse-apps/lutris bundle or Ubuntu universe".to_owned(),
                    app.package_or_ref.to_owned(),
                    "Isolated under /opt/norse-apps/lutris with a scoped wrapper so Ubuntu system Python and GTK libraries remain untouched."
                        .to_owned(),
                ),
                "lact" if !profile.init.is_systemd() => (
                    app.source_hint.to_owned(),
                    app.package_or_ref.to_owned(),
                    format!(
                        "Verified via SHA-256 VendorPin; stages non-systemd LSB /etc/init.d/lactd adapter ({} init).",
                        profile.init.slug()
                    ),
                ),
                "davinci-resolve"
                    if matches!(
                        profile.base,
                        DebianBase::Bookworm12 | DebianBase::UbuntuJammy2204
                    ) =>
                {
                    (
                        app.source_hint.to_owned(),
                        app.package_or_ref.to_owned(),
                        "Supports Free and Studio user-downloaded archives with pre-t64 runtime deps (libapr1, libaprutil1, libasound2), reversible GLib isolation, and resolve group permissions."
                            .to_owned(),
                    )
                }
                _ => (
                    app.source_hint.to_owned(),
                    app.package_or_ref.to_owned(),
                    app.notes.to_owned(),
                ),
            };

            CuratedEntryView {
                app,
                id: app.id,
                source_hint,
                package_or_ref,
                notes,
                verdict,
                permitted,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// DaVinci Resolve (Free & Studio, user-downloaded; D53)
// ---------------------------------------------------------------------------

/// Edition of a user-downloaded DaVinci Resolve Linux installer archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResolveEdition {
    /// DaVinci Resolve (Free edition).
    Free,
    /// DaVinci Resolve Studio (paid edition).
    Studio,
}

impl ResolveEdition {
    /// Plain English edition label.
    pub const fn label(self) -> &'static str {
        match self {
            ResolveEdition::Free => "DaVinci Resolve (Free)",
            ResolveEdition::Studio => "DaVinci Resolve Studio",
        }
    }
}

impl fmt::Display for ResolveEdition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Validated metadata extracted from a user-downloaded DaVinci Resolve archive path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveArchiveInfo {
    /// Free or Studio edition.
    pub edition: ResolveEdition,
    /// Parsed version string (for example `"19.1.2"` or `"21.0.1"`).
    pub version: String,
    /// Archive file extension without leading dot (`"zip"` or `"run"`).
    pub extension: String,
}

/// Validates a user-downloaded DaVinci Resolve archive path without touching the filesystem.
///
/// Accepts filenames such as `DaVinci_Resolve_19.1.2_Linux.zip`,
/// `DaVinci_Resolve_Studio_19.1.2_Linux.zip`, or the extracted `.run` equivalents.
/// Rejects path traversal (`..`), NUL or control characters, unexpected filenames,
/// and unsupported major versions with one clear user-facing sentence.
pub fn validate_resolve_archive(path: &Path) -> Result<ResolveArchiveInfo, String> {
    let Some(raw_path) = path.to_str() else {
        return Err("The DaVinci Resolve archive path must be valid UTF-8.".to_owned());
    };

    if raw_path.is_empty() {
        return Err("The DaVinci Resolve archive path cannot be empty.".to_owned());
    }

    if raw_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(
            "The DaVinci Resolve archive path contains invalid control characters.".to_owned(),
        );
    }

    if path.components().any(|c| matches!(c, Component::ParentDir)) || raw_path.contains("..") {
        return Err(
            "The DaVinci Resolve archive path must not contain parent-directory traversal ('..')."
                .to_owned(),
        );
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("The DaVinci Resolve archive path must name a file.".to_owned());
    };

    let (edition, after_prefix) = if let Some(rest) =
        file_name.strip_prefix("DaVinci_Resolve_Studio_")
    {
        (ResolveEdition::Studio, rest)
    } else if let Some(rest) = file_name.strip_prefix("DaVinci_Resolve_") {
        (ResolveEdition::Free, rest)
    } else {
        return Err(format!(
            "Unsupported DaVinci Resolve filename '{file_name}'; expected DaVinci_Resolve_<version>_Linux.zip or .run."
        ));
    };

    let (version_str, extension) = if let Some(ver) = after_prefix.strip_suffix("_Linux.zip") {
        (ver, "zip")
    } else if let Some(ver) = after_prefix.strip_suffix("_Linux.run") {
        (ver, "run")
    } else {
        return Err(format!(
            "Unsupported DaVinci Resolve archive '{file_name}'; only _Linux.zip and _Linux.run files are accepted."
        ));
    };

    validate_resolve_version(version_str)?;

    Ok(ResolveArchiveInfo {
        edition,
        version: version_str.to_owned(),
        extension: extension.to_owned(),
    })
}

/// Discovers valid user-downloaded DaVinci Resolve Linux archives (`DaVinci_Resolve*_Linux.{zip,run}`)
/// checking `~/Downloads` FIRST, then `$HOME` (up to depth 3), and finally mounted data drives
/// (`/mnt`, `/media`, `/run/media`, up to depth 3). Never follows symlinks and caps directory scans.
pub fn discover_resolve_archives(
    home: Option<&Path>,
    root: &SysRoot,
) -> Vec<(PathBuf, ResolveArchiveInfo)> {
    let mut found: Vec<(PathBuf, ResolveArchiveInfo)> = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut visited_dirs: usize = 0;

    fn scan_dir(
        dir: &Path,
        depth: usize,
        max_depth: usize,
        visited_dirs: &mut usize,
        seen: &mut BTreeSet<PathBuf>,
        out: &mut Vec<(PathBuf, ResolveArchiveInfo)>,
    ) {
        const MAX_DIRS: usize = 256;
        if depth > max_depth || *visited_dirs >= MAX_DIRS {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
        *visited_dirs += 1;

        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut subdirs = Vec::new();
        let mut files = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                files.push(p);
            } else if m.is_dir() {
                // Skip hidden/cache directories during home scan.
                if let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && !name.starts_with('.')
                    && !matches!(name, "node_modules" | "target" | "SteamLibrary" | "steamapps")
                {
                    subdirs.push(p);
                }
            }
        }
        files.sort();
        for p in files {
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.starts_with("DaVinci_Resolve_")
                && let Ok(info) = validate_resolve_archive(&p)
                && seen.insert(p.clone())
            {
                out.push((p, info));
            }
        }
        subdirs.sort();
        for sub in subdirs {
            scan_dir(&sub, depth + 1, max_depth, visited_dirs, seen, out);
        }
    }

    // 1. Always search ~/Downloads FIRST.
    if let Some(h) = home {
        let downloads = h.join("Downloads");
        scan_dir(&downloads, 0, 2, &mut visited_dirs, &mut seen, &mut found);
        // 2. Remaining non-hidden folders under $HOME (depth <= 3).
        scan_dir(h, 0, 3, &mut visited_dirs, &mut seen, &mut found);
    }

    // 3. Mounted external/secondary data disks (/mnt, /media, /run/media).
    for mount_base in ["/mnt", "/media", "/run/media"] {
        let base = root.path(mount_base);
        scan_dir(&base, 0, 3, &mut visited_dirs, &mut seen, &mut found);
    }

    found
}

fn validate_resolve_version(version: &str) -> Result<(), String> {
    let parts: Vec<&str> = version.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return Err(format!(
            "Unsupported DaVinci Resolve version '{version}'; expected MAJOR.MINOR or MAJOR.MINOR.PATCH."
        ));
    }

    for part in &parts {
        if part.is_empty() || part.len() > 4 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "Unsupported DaVinci Resolve version '{version}'; version segments must be numeric."
            ));
        }
    }

    let major: u32 = parts[0].parse().map_err(|_| {
        format!("Unsupported DaVinci Resolve version '{version}'; major version is out of range.")
    })?;

    if !(RESOLVE_MIN_MAJOR..=RESOLVE_MAX_MAJOR).contains(&major) {
        return Err(format!(
            "DaVinci Resolve version '{version}' is outside the supported Linux range ({RESOLVE_MIN_MAJOR} to {RESOLVE_MAX_MAJOR})."
        ));
    }

    Ok(())
}

/// One discrete step in a planned DaVinci Resolve setup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveStep {
    /// Stable lowercase identifier for this step.
    pub id: String,
    /// Plain English description of the step.
    pub description: String,
    /// Preview commands describing what the step would run (never executed by this module).
    pub commands: Vec<String>,
    /// True when the step can be cleanly reversed without reinstalling Resolve.
    pub reversible: bool,
}

/// Pure, read-only setup plan for installing a user-downloaded DaVinci Resolve archive (D53).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveSetupPlan {
    /// Validated archive details.
    pub archive: ResolveArchiveInfo,
    /// Debian runtime library packages required on testing/sid.
    pub apt_dependencies: Vec<String>,
    /// Dedicated least-privilege group for writable Resolve directories.
    pub group_name: String,
    /// Octal permission mode for group-writable directories (`0750`).
    pub dir_mode: String,
    /// Octal permission mode for group-writable files (`0640`).
    pub file_mode: String,
    /// Directories granted group ownership under [`Self::group_name`].
    pub group_writable_paths: Vec<String>,
    /// Directory receiving reversibly disabled bundled GLib libraries.
    pub disabled_libs_dir: String,
    /// Conflicting bundled GLib shared-library patterns moved into [`Self::disabled_libs_dir`].
    pub disabled_lib_patterns: Vec<String>,
    /// Ordered setup steps.
    pub steps: Vec<ResolveStep>,
    /// Plain English note covering `dvcp-aac` (Studio) and `ffmpeg` audio transcoding (Free).
    pub audio_note: String,
    /// Wayland and NVIDIA environment guidance.
    pub wayland_nvidia_notes: Vec<String>,
    /// Snapshot of [`CURATED_INSTALL_OPEN`].
    pub gate_open: bool,
}

/// Builds a pure, reversible DaVinci Resolve setup plan for `archive` without touching disk.
///
/// The plan isolates conflicting bundled GLib libraries into `/opt/resolve/libs/disabled/`,
/// configures a dedicated `resolve` group with `0750`/`0640` permissions (never world-writable),
/// and attaches edition-appropriate `dvcp-aac` / `ffmpeg` audio notes plus Wayland + NVIDIA
/// guidance when `nvidia_present` is true.
pub fn plan_resolve_setup(archive: &ResolveArchiveInfo, nvidia_present: bool) -> ResolveSetupPlan {
    let apt_dependencies = vec![
        "libapr1t64".to_owned(),
        "libaprutil1t64".to_owned(),
        "libasound2t64".to_owned(),
        "libxcb-cursor0".to_owned(),
        "libxcb-composite0".to_owned(),
        "libxcb-damage0".to_owned(),
        "libxcb-xinerama0".to_owned(),
        "libxcb-xinput0".to_owned(),
        "ocl-icd-libopencl1".to_owned(),
    ];

    let group_writable_paths = vec![
        "/opt/resolve/.license".to_owned(),
        "/opt/resolve/configs".to_owned(),
        "/opt/resolve/logs".to_owned(),
        "/var/BlackmagicDesign".to_owned(),
    ];

    let disabled_lib_patterns = vec![
        "/opt/resolve/libs/libglib-2.0.so*".to_owned(),
        "/opt/resolve/libs/libgio-2.0.so*".to_owned(),
        "/opt/resolve/libs/libgmodule-2.0.so*".to_owned(),
        "/opt/resolve/libs/libgobject-2.0.so*".to_owned(),
    ];

    let mut steps = Vec::new();

    steps.push(ResolveStep {
        id: "install-apt-deps".to_owned(),
        description: "Install required Debian runtime libraries via APT.".to_owned(),
        commands: vec![format!(
            "apt-get install --no-install-recommends {}",
            apt_dependencies.join(" ")
        )],
        reversible: true,
    });

    let installer_name = match archive.edition {
        ResolveEdition::Free => format!("DaVinci_Resolve_{}_Linux.run", archive.version),
        ResolveEdition::Studio => {
            format!("DaVinci_Resolve_Studio_{}_Linux.run", archive.version)
        }
    };

    let mut run_cmds = Vec::new();
    if archive.extension == "zip" {
        run_cmds.push(format!(
            "unzip -o DaVinci_Resolve_{}_Linux.zip {installer_name}",
            match archive.edition {
                ResolveEdition::Free => archive.version.clone(),
                ResolveEdition::Studio => format!("Studio_{}", archive.version),
            }
        ));
    }
    run_cmds.push(format!(
        "SKIP_PACKAGE_CHECK=1 ./{installer_name} --noconfirm"
    ));

    steps.push(ResolveStep {
        id: "run-vendor-installer".to_owned(),
        description: format!(
            "Run the official {} {} installer into /opt/resolve with SKIP_PACKAGE_CHECK=1.",
            archive.edition.label(),
            archive.version
        ),
        commands: run_cmds,
        reversible: false,
    });

    let mut move_cmds = vec![format!("mkdir -p {RESOLVE_DISABLED_LIBS_DIR}")];
    for pattern in &disabled_lib_patterns {
        move_cmds.push(format!("mv -n {pattern} {RESOLVE_DISABLED_LIBS_DIR}/"));
    }

    steps.push(ResolveStep {
        id: "isolate-bundled-glib".to_owned(),
        description: "Reversibly move conflicting bundled GLib libraries into /opt/resolve/libs/disabled/ so Resolve uses Debian system libraries.".to_owned(),
        commands: move_cmds,
        reversible: true,
    });

    let mut perm_cmds = vec![
        format!("groupadd --system --force {RESOLVE_GROUP}"),
        format!("usermod -aG {RESOLVE_GROUP} <user>"),
    ];
    for dir in &group_writable_paths {
        perm_cmds.push(format!("mkdir -p {dir}"));
        perm_cmds.push(format!("chgrp -R {RESOLVE_GROUP} {dir}"));
        perm_cmds.push(format!(
            "find {dir} -type d -exec chmod {RESOLVE_DIR_MODE} {{}} +"
        ));
        perm_cmds.push(format!(
            "find {dir} -type f -exec chmod {RESOLVE_FILE_MODE} {{}} +"
        ));
    }

    steps.push(ResolveStep {
        id: "configure-least-privilege-permissions".to_owned(),
        description: "Create the dedicated resolve group and apply 0750 directory and 0640 file permissions to writable Resolve state paths.".to_owned(),
        commands: perm_cmds,
        reversible: true,
    });

    let audio_note = match archive.edition {
        ResolveEdition::Studio => "For AAC audio support in DaVinci Resolve Studio on Linux, install the pinned dvcp-aac IOPlugin into /opt/resolve/IOPlugins/; ffmpeg can also transcode unsupported streams to PCM when needed.".to_owned(),
        ResolveEdition::Free => "DaVinci Resolve Free on Linux does not decode AAC or H.264/H.265 natively (dvcp-aac targets Studio); transcode audio tracks to PCM with ffmpeg (ffmpeg -i input.mp4 -c:v copy -c:a pcm_s16le output.mov).".to_owned(),
    };

    steps.push(ResolveStep {
        id: "audio-codec-guidance".to_owned(),
        description: audio_note.clone(),
        commands: match archive.edition {
            ResolveEdition::Studio => vec![
                "install -m 0644 dvcp-aac.dvcp /opt/resolve/IOPlugins/dvcp-aac.dvcp.bundle/Contents/Linux-x86-64/dvcp-aac.dvcp".to_owned(),
            ],
            ResolveEdition::Free => vec![
                "ffmpeg -i input.mp4 -c:v copy -c:a pcm_s16le output.mov".to_owned(),
            ],
        },
        reversible: true,
    });

    let mut wayland_nvidia_notes = vec![
        "Launch DaVinci Resolve with QT_QPA_PLATFORM=xcb on Wayland compositors so Qt dialogs render reliably via XWayland.".to_owned(),
    ];

    if nvidia_present {
        wayland_nvidia_notes.push(
            "NVIDIA GPU detected: Resolve requires NVIDIA driver 570 or newer with CUDA/OpenCL support.".to_owned(),
        );
        wayland_nvidia_notes.push(
            "Set Wayland + NVIDIA environment variables: __GLX_VENDOR_LIBRARY_NAME=nvidia, NVD_BACKEND=direct, and LIBVA_DRIVER_NAME=nvidia (never set global GBM_BACKEND=nvidia-drm, which can crash Hyprland/Firefox on Wayland).".to_owned(),
        );
    } else {
        wayland_nvidia_notes.push(
            "No NVIDIA GPU reported: ensure a supported AMD ROCm or OpenCL runtime is installed for GPU compute.".to_owned(),
        );
    }

    ResolveSetupPlan {
        archive: archive.clone(),
        apt_dependencies,
        group_name: RESOLVE_GROUP.to_owned(),
        dir_mode: RESOLVE_DIR_MODE.to_owned(),
        file_mode: RESOLVE_FILE_MODE.to_owned(),
        group_writable_paths,
        disabled_libs_dir: RESOLVE_DISABLED_LIBS_DIR.to_owned(),
        disabled_lib_patterns,
        steps,
        audio_note,
        wayland_nvidia_notes,
        gate_open: CURATED_INSTALL_OPEN,
    }
}

// ---------------------------------------------------------------------------
// Hyprland configurator & critical-app guard (D58)
// ---------------------------------------------------------------------------

const HYPRLAND_COMPOSITOR_PKGS: &[&str] = &["hyprland"];
const HYPRLAND_LOCKSCREEN_PKGS: &[&str] = &["hyprlock"];
const HYPRLAND_PORTAL_PKGS: &[&str] = &["xdg-desktop-portal-hyprland"];
const HYPRLAND_TERMINAL_PKGS: &[&str] = &["kitty", "foot", "alacritty"];
const HYPRLAND_POLKIT_PKGS: &[&str] = &[
    "hyprpolkitagent",
    "polkit-kde-agent-1",
    "lxpolkit",
    "mate-polkit",
    "policykit-1-gnome",
    "xfce-polkit",
];

/// Installation status of one Hyprland session component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandComponentStatus {
    /// Human-readable component role.
    pub role: &'static str,
    /// Debian package names that satisfy this role.
    pub candidates: &'static [&'static str],
    /// Installed Debian package names matching [`Self::candidates`].
    pub installed_matches: Vec<String>,
    /// True when at least one candidate package is installed.
    pub present: bool,
    /// True when removing or breaking this component risks locking the user out of their session.
    pub critical: bool,
}

/// Readiness and critical-app guard assessment for a Hyprland session (D58).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandAssessment {
    /// Status of each required Hyprland session component.
    pub components: Vec<HyprlandComponentStatus>,
    /// True when all required components are installed.
    pub ready: bool,
    /// Plain English summary of each missing component.
    pub missing: Vec<String>,
    /// Critical-app guard warnings flagging missing critical components or session lockout risks.
    pub critical_guard_warnings: Vec<String>,
    /// Installed critical packages guarded against accidental removal (`hyprland`, `hyprlock`,
    /// and installed lifeline terminals).
    pub protected_packages: Vec<String>,
    /// True when NVIDIA is loaded and the Wayland environment drop-in is recommended.
    pub nvidia_env_recommended: bool,
    /// Rendered managed Wayland + NVIDIA environment drop-in when `nvidia_loaded` is true.
    pub nvidia_env_dropin: Option<String>,
}

fn find_installed_matches(installed: &[Package], candidates: &[&str]) -> Vec<String> {
    let mut matches = Vec::new();
    for &cand in candidates {
        if installed
            .iter()
            .any(|pkg| pkg.is_installed() && pkg.name == cand)
        {
            matches.push(cand.to_owned());
        }
    }
    matches
}

/// Assesses whether the installed Debian package set is ready for a Hyprland session
/// and evaluates the critical-app lockout guard (D58).
///
/// Checks `hyprland`, `hyprlock`, `xdg-desktop-portal-hyprland`, at least one lifeline
/// terminal (`kitty`, `foot`, or `alacritty`), and a polkit authentication agent.
pub fn assess_hyprland_readiness(installed: &[Package], nvidia_loaded: bool) -> HyprlandAssessment {
    let specs: &[(&'static str, &'static [&'static str], bool)] = &[
        ("compositor", HYPRLAND_COMPOSITOR_PKGS, true),
        ("lockscreen", HYPRLAND_LOCKSCREEN_PKGS, true),
        ("desktop portal", HYPRLAND_PORTAL_PKGS, false),
        ("lifeline terminal", HYPRLAND_TERMINAL_PKGS, true),
        ("polkit authentication agent", HYPRLAND_POLKIT_PKGS, false),
    ];

    let mut components = Vec::with_capacity(specs.len());
    let mut missing = Vec::new();
    let mut critical_guard_warnings = Vec::new();
    let mut protected_packages = Vec::new();

    for &(role, candidates, critical) in specs {
        let installed_matches = find_installed_matches(installed, candidates);
        let present = !installed_matches.is_empty();

        if !present {
            missing.push(format!(
                "Missing {role} (expected one of: {}).",
                candidates.join(", ")
            ));
            if critical {
                let warning = match role {
                    "compositor" => {
                        "Critical app guard: hyprland is not installed; the Hyprland graphical session cannot start.".to_owned()
                    }
                    "lockscreen" => {
                        "Critical app guard: hyprlock is not installed; the Hyprland session has no screen lock.".to_owned()
                    }
                    "lifeline terminal" => {
                        "Critical app guard: no lifeline terminal (kitty, foot, or alacritty) is installed; you could be locked out of recovery inside Hyprland.".to_owned()
                    }
                    _ => format!("Critical app guard: missing required component {role}."),
                };
                critical_guard_warnings.push(warning);
            }
        } else if critical {
            protected_packages.extend(installed_matches.iter().cloned());
        }

        components.push(HyprlandComponentStatus {
            role,
            candidates,
            installed_matches,
            present,
            critical,
        });
    }

    let ready = missing.is_empty();
    let nvidia_env_dropin = nvidia_loaded.then(render_nvidia_wayland_env);

    HyprlandAssessment {
        components,
        ready,
        missing,
        critical_guard_warnings,
        protected_packages,
        nvidia_env_recommended: nvidia_loaded,
        nvidia_env_dropin,
    }
}

/// Evaluates whether removing or breaking the packages in `affected_packages` would violate
/// the Hyprland critical-app guard for the currently `installed` package set (D58).
///
/// Flags any planned removal or breakage of `hyprland`, `hyprlock`, or the last remaining
/// lifeline terminal (`kitty`, `foot`, or `alacritty`).
pub fn check_hyprland_critical_guard(
    installed: &[Package],
    affected_packages: &[&str],
) -> Vec<String> {
    let mut warnings = Vec::new();

    let is_affected = |name: &str| affected_packages.contains(&name);

    let hyprland_installed =
        !find_installed_matches(installed, HYPRLAND_COMPOSITOR_PKGS).is_empty();
    if hyprland_installed && is_affected("hyprland") {
        warnings.push(
            "Critical app guard: removing or breaking hyprland would prevent your graphical session from starting.".to_owned(),
        );
    }

    let hyprlock_installed =
        !find_installed_matches(installed, HYPRLAND_LOCKSCREEN_PKGS).is_empty();
    if hyprlock_installed && is_affected("hyprlock") {
        warnings.push(
            "Critical app guard: removing or breaking hyprlock would leave your Hyprland session without a screen lock.".to_owned(),
        );
    }

    let installed_terminals = find_installed_matches(installed, HYPRLAND_TERMINAL_PKGS);
    if !installed_terminals.is_empty() {
        let remaining: Vec<&String> = installed_terminals
            .iter()
            .filter(|term| !is_affected(term.as_str()))
            .collect();
        if remaining.is_empty() {
            warnings.push(format!(
                "Critical app guard: removing or breaking {} would remove the last lifeline terminal and could lock you out of recovery.",
                installed_terminals.join(", ")
            ));
        }
    }

    warnings
}

/// Renders a reversible Wayland + NVIDIA environment drop-in file for Hyprland (D58).
///
/// Always begins with [`MANAGED_HEADER`] so it can be cleanly identified and reverted.
/// Intentionally omits `GBM_BACKEND=nvidia-drm`, which breaks hybrid setups and causes
/// Hyprland/Firefox Wayland crashes on modern NVIDIA drivers.
pub fn render_nvidia_wayland_env() -> String {
    format!(
        "\
{MANAGED_HEADER}
# Reversible Wayland and NVIDIA environment drop-in for Hyprland.
LIBVA_DRIVER_NAME=nvidia
__GLX_VENDOR_LIBRARY_NAME=nvidia
NVD_BACKEND=direct
ELECTRON_OZONE_PLATFORM_HINT=auto
"
    )
}

// ---------------------------------------------------------------------------
// Wave 9: Debian sid Hyprland session packages, Noctalia v5 Rank 3 build spec,
// extended readiness & lifeline guard, GPU-aware hardware planner, sanitized
// modular templates, and non-destructive user config deployment planner
// (`docs/research/hyprland_noctalia_debian.md` §1-§5).
// ---------------------------------------------------------------------------

/// Full Rank 1 Debian sid/testing package set for a complete Hyprland session.
///
/// Includes the compositor, lockscreen, idle daemon, wallpaper daemon, polkit agent,
/// desktop portals, XWayland bridge, graphical display configurator, UI font, and
/// default lifeline terminal.
pub const HYPRLAND_SESSION_PACKAGES: &[&str] = &[
    "hyprland",
    "hyprlock",
    "hypridle",
    "hyprpaper",
    "hyprpolkitagent",
    "xdg-desktop-portal-hyprland",
    "xdg-desktop-portal-gtk",
    "xwayland",
    "nwg-displays",
    "fonts-inter",
    "fonts-jetbrains-mono",
    "wl-clipboard",
    "cliphist",
    "grim",
    "slurp",
    "playerctl",
    "brightnessctl",
    "ddcutil",
    "x11-xserver-utils",
    "wireplumber",
    "pipewire-pulse",
    "desktop-base",
    "fastfetch",
    "kitty",
];

/// Minimal Rank 1 Debian sid/testing package set for a barebones Hyprland session (no Noctalia).
pub const HYPRLAND_BAREBONES_PACKAGES: &[&str] = &[
    "hyprland",
    "hyprlock",
    "hypridle",
    "hyprpaper",
    "hyprpolkitagent",
    "xdg-desktop-portal-hyprland",
    "xdg-desktop-portal-gtk",
    "xwayland",
    "wl-clipboard",
    "kitty",
];

/// Verified Meson and C++23 Debian sid build dependency catalog for Noctalia v5 (Rank 3).
pub const NOCTALIA_BUILD_DEPS: &[&str] = &[
    // Build tools
    "meson",
    "ninja-build",
    "just",
    "g++",
    "pkgconf",
    "mmdebstrap",
    "dpkg-dev",
    // Wayland and graphics
    "libwayland-dev",
    "wayland-protocols",
    "libegl-dev",
    "libgles-dev",
    "libepoxy-dev",
    "libxkbcommon-dev",
    // Text, SVG, and data formats
    "libcairo2-dev",
    "libpango1.0-dev",
    "libharfbuzz-dev",
    "libfreetype-dev",
    "libfontconfig-dev",
    "librsvg2-dev",
    "libmd4c-dev",
    "libtomlplusplus-dev",
    "nlohmann-json3-dev",
    "libstb-dev",
    // System, audio, and security
    "libsdbus-c++-dev",
    "libglib2.0-dev",
    "libsecret-1-dev",
    "libsodium-dev",
    "libpam0g-dev",
    "libpolkit-agent-1-dev",
    "libpolkit-gobject-1-dev",
    "libpipewire-0.3-dev",
    "libwireplumber-0.5-dev",
    "libcurl4-gnutls-dev",
    "libqalculate-dev",
    "libxml2-dev",
    "libical-dev",
    // Images, audio files, and memory
    "libwebp-dev",
    "libjxl-dev",
    "libsndfile1-dev",
    "libjemalloc-dev",
];

/// Official upstream GitHub repository for Noctalia v5.
pub const NOCTALIA_UPSTREAM_REPO: &str = "https://github.com/noctalia-dev/noctalia";

/// Allowed HTTPS hosts for Noctalia v5 source tarball downloads.
pub const NOCTALIA_ALLOWED_HOSTS: &[&str] = &["github.com", "codeload.github.com"];

/// Maximum permitted source tarball size (64 MiB) for Noctalia v5 Rank 3 builds.
pub const NOCTALIA_MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

/// Canonical Meson setup flags for clean-chroot Noctalia v5 builds on Debian sid.
pub const NOCTALIA_MESON_FLAGS: &[&str] = &[
    "--prefix=/usr",
    "--buildtype=release",
    "-Dsystem_libraries=false",
];

/// Installed asset path for the license-clean white Debian Open Use swirl logo.
pub const NOCTALIA_DEBIAN_LOGO_PATH: &str = "/usr/share/noctalia/assets/debian-logo-white.svg";

/// Resolves the Noctalia launcher/dock SVG or PNG logo path for `kind` inside `root`.
///
/// Returns [`NOCTALIA_DEBIAN_LOGO_PATH`] on Debian or unrecognized hosts. On Kubuntu, probes
/// standard Kubuntu icon/pixmap locations in `root` before falling back to
/// `/usr/share/icons/hicolor/scalable/apps/debian-update-kubuntu.svg`. Other non-Debian
/// distributions resolve to `/usr/share/icons/hicolor/scalable/apps/debian-update-<slug>.svg`.
#[must_use]
pub fn noctalia_logo_path_for_distro(kind: DistroKind, root: &SysRoot) -> String {
    match kind {
        DistroKind::Debian | DistroKind::UnknownDebianLike => {
            NOCTALIA_DEBIAN_LOGO_PATH.to_owned()
        }
        DistroKind::Kubuntu => {
            const KUBUNTU_CANDIDATES: &[&str] = &[
                "/usr/share/icons/hicolor/scalable/places/start-here-kubuntu.svg",
                "/usr/share/icons/hicolor/scalable/apps/debian-update-kubuntu.svg",
                "/usr/share/pixmaps/kubuntu-logo.png",
            ];
            for candidate in KUBUNTU_CANDIDATES {
                if root.path(candidate).exists() {
                    return (*candidate).to_owned();
                }
            }
            "/usr/share/icons/hicolor/scalable/apps/debian-update-kubuntu.svg".to_owned()
        }
        other => format!(
            "/usr/share/icons/hicolor/scalable/apps/debian-update-{}.svg",
            other.slug()
        ),
    }
}

/// Expected Wayland session desktop file installed by Debian's `hyprland` package.
pub const HYPRLAND_WAYLAND_SESSION_DESKTOP: &str = "/usr/share/wayland-sessions/hyprland.desktop";

/// Optional UWSM-wrapped Hyprland Wayland session desktop file.
pub const HYPRLAND_UWSM_SESSION_DESKTOP: &str = "/usr/share/wayland-sessions/hyprland-uwsm.desktop";

/// Kernel sysfs parameter reporting whether NVIDIA DRM KMS modeset is active.
pub const NVIDIA_DRM_MODESET_PARAM: &str = "/sys/module/nvidia_drm/parameters/modeset";

const HYPRLAND_NOCTALIA_PKGS: &[&str] = &["noctalia"];
const HYPRLAND_IDLE_PKGS: &[&str] = &["hypridle"];
const HYPRLAND_XWAYLAND_PKGS: &[&str] = &["xwayland"];
const HYPRLAND_NVIDIA_VAAPI_PKGS: &[&str] = &["nvidia-vaapi-driver"];
const HYPRLAND_UWSM_PKGS: &[&str] = &["uwsm"];

/// Returns the Rank 1 Debian package list needed to complete a Hyprland session.
///
/// Omits `kitty` if any lifeline terminal (`kitty`, `foot`, or `alacritty`) is already installed,
/// and omits packages that are already installed in `installed`.
pub fn hyprland_session_install_packages(installed: &[Package]) -> Vec<&'static str> {
    let has_terminal = !find_installed_matches(installed, HYPRLAND_TERMINAL_PKGS).is_empty();
    let mut needed = Vec::new();
    for &pkg_name in HYPRLAND_SESSION_PACKAGES {
        if pkg_name == "kitty" && has_terminal {
            continue;
        }
        let already = installed
            .iter()
            .any(|p| p.is_installed() && p.name == pkg_name);
        if !already {
            needed.push(pkg_name);
        }
    }
    needed
}

/// Returns the Rank 1 Debian package list needed for a minimal barebones Hyprland session
/// without Noctalia.
///
/// Omits `kitty` if any lifeline terminal (`kitty`, `foot`, or `alacritty`) is already installed,
/// and omits packages that are already installed in `installed`.
pub fn hyprland_barebones_install_packages(installed: &[Package]) -> Vec<&'static str> {
    let has_terminal = !find_installed_matches(installed, HYPRLAND_TERMINAL_PKGS).is_empty();
    let mut needed = Vec::new();
    for &pkg_name in HYPRLAND_BAREBONES_PACKAGES {
        if pkg_name == "kitty" && has_terminal {
            continue;
        }
        let already = installed
            .iter()
            .any(|p| p.is_installed() && p.name == pkg_name);
        if !already {
            needed.push(pkg_name);
        }
    }
    needed
}

/// Complete Rank 3 clean-chroot (`mmdebstrap`) build specification for Noctalia v5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoctaliaBuildSpec {
    /// Pinned Noctalia v5 semantic release version (for example `"5.3.0"`).
    pub version: String,
    /// Verified [`VendorPin`] pointing to an immutable GitHub release tag tarball.
    pub source_pin: VendorPin,
    /// Verified Debian sid Meson/C++23 build dependencies.
    pub build_deps: &'static [&'static str],
    /// Meson configuration flags used inside the isolated `mmdebstrap` chroot.
    pub meson_flags: &'static [&'static str],
    /// Expected native Debian package filename built with `dpkg-shlibdeps`.
    pub deb_filename: String,
    /// Allowed filesystem prefixes enforced by Footprint Guard.
    pub footprint_allowed_prefixes: Vec<String>,
    /// Post-build smoke-test commands verifying binary and IPC contract.
    pub smoke_test_commands: Vec<String>,
}

fn validate_noctalia_v5_version(version: &str) -> Result<(), String> {
    let parts: Vec<&str> = version.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return Err(format!(
            "Invalid Noctalia v5 version '{version}'; expected 5.MINOR or 5.MINOR.PATCH."
        ));
    }
    for part in &parts {
        if part.is_empty() || part.len() > 4 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "Invalid Noctalia v5 version '{version}'; version segments must be ASCII digits."
            ));
        }
    }
    if parts[0] != "5" {
        return Err(format!(
            "Unsupported Noctalia major version in '{version}'; only Noctalia v5 is supported."
        ));
    }
    Ok(())
}

/// Builds and validates a [`VendorPin`] for an immutable Noctalia v5 GitHub release tag tarball.
///
/// Rejects non-v5 versions, floating branches, invalid SHA-256 digests, and oversized archives.
pub fn noctalia_v5_source_pin(
    version: &str,
    sha256_hex: &str,
    expected_bytes: Option<u64>,
) -> Result<VendorPin, String> {
    validate_noctalia_v5_version(version)?;

    let pin = VendorPin {
        package: "noctalia".to_owned(),
        version: version.to_owned(),
        url: format!("{NOCTALIA_UPSTREAM_REPO}/archive/refs/tags/v{version}.tar.gz"),
        allowed_hosts: NOCTALIA_ALLOWED_HOSTS
            .iter()
            .map(|h| (*h).to_owned())
            .collect(),
        sha256_hex: sha256_hex.to_owned(),
        expected_bytes,
        max_bytes: NOCTALIA_MAX_SOURCE_BYTES,
    };

    validate_pin(&pin).map_err(|err| format!("Invalid Noctalia v5 VendorPin: {err}."))?;
    Ok(pin)
}

/// Builds a complete Rank 3 clean-chroot (`mmdebstrap`) build specification for Noctalia v5.
pub fn noctalia_v5_build_spec(
    version: &str,
    sha256_hex: &str,
    expected_bytes: Option<u64>,
) -> Result<NoctaliaBuildSpec, String> {
    let source_pin = noctalia_v5_source_pin(version, sha256_hex, expected_bytes)?;
    Ok(NoctaliaBuildSpec {
        version: version.to_owned(),
        source_pin,
        build_deps: NOCTALIA_BUILD_DEPS,
        meson_flags: NOCTALIA_MESON_FLAGS,
        deb_filename: format!("noctalia_{version}-1~norse1_amd64.deb"),
        footprint_allowed_prefixes: vec![
            "/usr/bin/noctalia".to_owned(),
            "/usr/share/noctalia/".to_owned(),
            "/usr/share/applications/dev.noctalia.Noctalia.desktop".to_owned(),
        ],
        smoke_test_commands: vec![
            "noctalia --version".to_owned(),
            "noctalia msg panel-toggle launcher".to_owned(),
            "noctalia msg settings-toggle".to_owned(),
        ],
    })
}

// ---------------------------------------------------------------------------
// Extended Hyprland + Noctalia session readiness and plan lifeline guard
// ---------------------------------------------------------------------------

/// Extended readiness report for a full Hyprland + Noctalia Wayland session on Debian.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandSessionReadiness {
    /// Core 5-role Hyprland readiness report from [`assess_hyprland_readiness`].
    pub base: HyprlandAssessment,
    /// Additional session components checked beyond [`assess_hyprland_readiness`].
    pub extra_components: Vec<HyprlandComponentStatus>,
    /// True when `noctalia` is installed.
    pub noctalia_present: bool,
    /// True when `hypridle` is installed.
    pub hypridle_present: bool,
    /// True when `xwayland` is installed.
    pub xwayland_present: bool,
    /// True when `nvidia-vaapi-driver` is installed.
    pub nvidia_vaapi_driver_present: bool,
    /// Value of `nvidia_drm.modeset` when `nvidia_loaded` is true (`Some(true)` for `Y`/`1`).
    pub nvidia_drm_modeset_enabled: Option<bool>,
    /// True when `/usr/share/wayland-sessions/hyprland.desktop` exists under `root`.
    pub wayland_session_desktop_present: bool,
    /// Warning when a stale `hyprland-uwsm.desktop` exists while `uwsm` is not installed.
    pub stale_uwsm_session_warning: Option<String>,
    /// True when all required session packages, desktop entry, and NVIDIA KMS checks pass.
    pub session_ready: bool,
    /// Combined plain English list of missing packages or system prerequisites.
    pub missing: Vec<String>,
    /// Non-fatal or critical session warnings.
    pub warnings: Vec<String>,
    /// Full set of installed session lifeline packages protected from removal.
    pub protected_packages: Vec<String>,
}

/// Assesses full Hyprland + Noctalia session readiness against installed packages and `root`.
///
/// Extends [`assess_hyprland_readiness`] by checking `noctalia`, `hypridle`, `xwayland`,
/// `nvidia-vaapi-driver`, `nvidia_drm.modeset=Y` (when `nvidia_loaded` is true), and
/// `/usr/share/wayland-sessions/hyprland.desktop`.
pub fn assess_hyprland_session_readiness(
    installed: &[Package],
    root: &SysRoot,
    nvidia_loaded: bool,
) -> HyprlandSessionReadiness {
    let base = assess_hyprland_readiness(installed, nvidia_loaded);

    let extra_specs: &[(&'static str, &'static [&'static str], bool)] = &[
        ("desktop shell", HYPRLAND_NOCTALIA_PKGS, true),
        ("idle daemon", HYPRLAND_IDLE_PKGS, false),
        ("xwayland bridge", HYPRLAND_XWAYLAND_PKGS, false),
        ("nvidia vaapi driver", HYPRLAND_NVIDIA_VAAPI_PKGS, false),
    ];

    let mut extra_components = Vec::with_capacity(extra_specs.len());
    for &(role, candidates, critical) in extra_specs {
        let installed_matches = find_installed_matches(installed, candidates);
        let present = !installed_matches.is_empty();
        extra_components.push(HyprlandComponentStatus {
            role,
            candidates,
            installed_matches,
            present,
            critical,
        });
    }

    let noctalia_present = extra_components[0].present;
    let hypridle_present = extra_components[1].present;
    let xwayland_present = extra_components[2].present;
    let nvidia_vaapi_driver_present = extra_components[3].present;

    let mut missing = base.missing.clone();
    let mut warnings = base.critical_guard_warnings.clone();

    if !noctalia_present {
        missing.push("Missing desktop shell (expected: noctalia).".to_owned());
    }
    if !hypridle_present {
        missing.push("Missing idle daemon (expected: hypridle).".to_owned());
    }
    if !xwayland_present {
        missing.push("Missing XWayland bridge (expected: xwayland).".to_owned());
    }

    let nvidia_drm_modeset_enabled = if nvidia_loaded {
        if !nvidia_vaapi_driver_present {
            missing.push(
                "Missing NVIDIA VA-API driver (expected: nvidia-vaapi-driver) for hardware video acceleration.".to_owned(),
            );
        }
        let modeset_path = root.path(NVIDIA_DRM_MODESET_PARAM);
        let enabled = fs::read_to_string(&modeset_path)
            .ok()
            .is_some_and(|raw| matches!(raw.trim(), "Y" | "y" | "1"));
        if !enabled {
            warnings.push(
                "NVIDIA kernel module is loaded without nvidia_drm.modeset=Y; enable modeset=1 before starting Hyprland.".to_owned(),
            );
        }
        Some(enabled)
    } else {
        None
    };

    let session_desktop_path = root.path(HYPRLAND_WAYLAND_SESSION_DESKTOP);
    let wayland_session_desktop_present = session_desktop_path.is_file();
    if !wayland_session_desktop_present {
        missing.push(format!(
            "Missing Wayland session entry {HYPRLAND_WAYLAND_SESSION_DESKTOP}; display managers will not list Hyprland."
        ));
    }

    let uwsm_installed = !find_installed_matches(installed, HYPRLAND_UWSM_PKGS).is_empty();
    let uwsm_desktop_path = root.path(HYPRLAND_UWSM_SESSION_DESKTOP);
    let uwsm_desktop_exists = uwsm_desktop_path.exists();
    // Per the Freedesktop Desktop Entry Specification, a session entry declaring
    // `TryExec=uwsm` (as shipped by Debian's own `hyprland` package) is automatically
    // hidden by SDDM/GDM/greetd when `uwsm` is absent — not a stale or broken entry.
    let uwsm_guarded_by_try_exec = uwsm_desktop_exists
        && fs::read_to_string(&uwsm_desktop_path)
            .ok()
            .is_some_and(|raw| {
                raw.lines()
                    .any(|line| line.trim().eq_ignore_ascii_case("TryExec=uwsm"))
            });
    let stale_uwsm_session_warning =
        if uwsm_desktop_exists && !uwsm_installed && !uwsm_guarded_by_try_exec {
            let msg = format!(
                "Stale session entry {HYPRLAND_UWSM_SESSION_DESKTOP} exists while uwsm is not installed; choose the standard Hyprland session at login."
            );
            warnings.push(msg.clone());
            Some(msg)
        } else {
            None
        };

    let mut protected_set = BTreeSet::new();
    for pkg in &base.protected_packages {
        protected_set.insert(pkg.clone());
    }
    for pkg in find_installed_matches(installed, HYPRLAND_NOCTALIA_PKGS) {
        protected_set.insert(pkg);
    }
    for pkg in find_installed_matches(installed, HYPRLAND_PORTAL_PKGS) {
        protected_set.insert(pkg);
    }
    for pkg in find_installed_matches(installed, HYPRLAND_POLKIT_PKGS) {
        protected_set.insert(pkg);
    }
    let protected_packages: Vec<String> = protected_set.into_iter().collect();

    let nvidia_ok =
        !nvidia_loaded || (nvidia_vaapi_driver_present && nvidia_drm_modeset_enabled == Some(true));
    let session_ready = base.ready
        && noctalia_present
        && hypridle_present
        && xwayland_present
        && wayland_session_desktop_present
        && nvidia_ok;

    HyprlandSessionReadiness {
        base,
        extra_components,
        noctalia_present,
        hypridle_present,
        xwayland_present,
        nvidia_vaapi_driver_present,
        nvidia_drm_modeset_enabled,
        wayland_session_desktop_present,
        stale_uwsm_session_warning,
        session_ready,
        missing,
        warnings,
        protected_packages,
    }
}

/// Verdict from [`check_hyprland_plan_lifeline`] evaluating whether a transaction plan
/// would remove or break a Hyprland session lifeline component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandLifelineVerdict {
    /// True when the planned transaction must be blocked to prevent session lockout or breakage.
    pub blocked: bool,
    /// True when holding the Hyprland package family for one run ("wait one run") is advised.
    pub wait_one_run_recommended: bool,
    /// Plain English descriptions of each lifeline violation.
    pub violations: Vec<String>,
    /// Deduplicated, sorted names of protected packages impacted by the transaction.
    pub affected_protected: Vec<String>,
    /// Actionable recovery or hold guidance when [`Self::blocked`] is true.
    pub advice: Option<String>,
}

/// Evaluates whether a planned APT transaction affecting `removed_or_broken` packages would
/// remove or break a Hyprland session lifeline component.
///
/// Blocks any plan that would remove or break `hyprland`, `hyprlock`, `noctalia`,
/// `xdg-desktop-portal-hyprland`, the last remaining polkit authentication agent,
/// or the last remaining lifeline terminal (`kitty`, `foot`, or `alacritty`).
pub fn check_hyprland_plan_lifeline(
    installed: &[Package],
    removed_or_broken: &[&str],
) -> HyprlandLifelineVerdict {
    let mut violations = Vec::new();
    let mut affected = BTreeSet::new();

    let is_affected = |name: &str| removed_or_broken.contains(&name);

    if !find_installed_matches(installed, HYPRLAND_COMPOSITOR_PKGS).is_empty()
        && is_affected("hyprland")
    {
        affected.insert("hyprland".to_owned());
        violations.push(
            "Lifeline guard: removing or breaking hyprland would prevent your graphical session from starting.".to_owned(),
        );
    }

    if !find_installed_matches(installed, HYPRLAND_LOCKSCREEN_PKGS).is_empty()
        && is_affected("hyprlock")
    {
        affected.insert("hyprlock".to_owned());
        violations.push(
            "Lifeline guard: removing or breaking hyprlock would leave your Hyprland session without a screen lock.".to_owned(),
        );
    }

    if !find_installed_matches(installed, HYPRLAND_NOCTALIA_PKGS).is_empty()
        && is_affected("noctalia")
    {
        affected.insert("noctalia".to_owned());
        violations.push(
            "Lifeline guard: removing or breaking noctalia would strip the active Wayland desktop shell, tray, and launcher.".to_owned(),
        );
    }

    if !find_installed_matches(installed, HYPRLAND_PORTAL_PKGS).is_empty()
        && is_affected("xdg-desktop-portal-hyprland")
    {
        affected.insert("xdg-desktop-portal-hyprland".to_owned());
        violations.push(
            "Lifeline guard: removing or breaking xdg-desktop-portal-hyprland would break screen sharing and desktop file dialogs.".to_owned(),
        );
    }

    let installed_polkit = find_installed_matches(installed, HYPRLAND_POLKIT_PKGS);
    if !installed_polkit.is_empty() {
        let remaining_polkit: Vec<&String> = installed_polkit
            .iter()
            .filter(|agent| !is_affected(agent.as_str()))
            .collect();
        if remaining_polkit.is_empty() {
            for agent in &installed_polkit {
                affected.insert(agent.clone());
            }
            violations.push(format!(
                "Lifeline guard: removing or breaking {} would remove the last polkit authentication agent.",
                installed_polkit.join(", ")
            ));
        }
    }

    let installed_terminals = find_installed_matches(installed, HYPRLAND_TERMINAL_PKGS);
    if !installed_terminals.is_empty() {
        let remaining_terms: Vec<&String> = installed_terminals
            .iter()
            .filter(|term| !is_affected(term.as_str()))
            .collect();
        if remaining_terms.is_empty() {
            for term in &installed_terminals {
                affected.insert(term.clone());
            }
            violations.push(format!(
                "Lifeline guard: removing or breaking {} would remove the last lifeline terminal and could lock you out of recovery.",
                installed_terminals.join(", ")
            ));
        }
    }

    let blocked = !violations.is_empty();
    let advice = blocked.then(|| {
        "Hold the Hyprland package family for one run (wait one run) until the Debian sid library transition completes.".to_owned()
    });

    HyprlandLifelineVerdict {
        blocked,
        wait_one_run_recommended: blocked,
        violations,
        affected_protected: affected.into_iter().collect(),
        advice,
    }
}

// ---------------------------------------------------------------------------
// GPU-aware Hyprland hardware configuration planner
// ---------------------------------------------------------------------------

/// Detected GPU topology used to generate safe Hyprland hardware drop-ins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GpuProfile {
    /// Single discrete NVIDIA GPU driving all displays.
    SingleNvidia,
    /// Hybrid laptop with an Intel or AMD iGPU driving the compositor and an NVIDIA dGPU for offload.
    HybridNvidia {
        /// Stable `/dev/dri/by-path/pci-...-card` path for the integrated GPU.
        igpu_by_path: String,
        /// Stable `/dev/dri/by-path/pci-...-card` path for the discrete NVIDIA GPU.
        dgpu_by_path: String,
    },
    /// Pure AMD GPU using Mesa (`radeonsi`).
    Amd,
    /// Pure Intel GPU using Mesa (`iHD`).
    Intel,
}

/// Configuration syntax used under `~/.config/hypr/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HyprConfigStyle {
    /// Modern modular Lua 5.5 configuration (`hyprland.lua` + `modules/*.lua`).
    Lua,
    /// Classic Hyprland `.conf` configuration (`hyprland.conf`).
    Conf,
}

/// Input options for [`plan_hyprland_hardware`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandHardwareOptions {
    /// Detected GPU topology.
    pub gpu: GpuProfile,
    /// Target Hyprland configuration syntax.
    pub style: HyprConfigStyle,
    /// True when `nvidia-vaapi-driver` (`/usr/lib/x86_64-linux-gnu/dri/nvidia_drv_video.so`) is installed.
    pub nvidia_vaapi_driver_installed: bool,
    /// True when `glxinfo -B` without overrides does not already select NVIDIA OpenGL.
    pub glx_needs_nvidia_vendor_override: bool,
    /// True only on older pre-Turing NVIDIA GPUs (PCI device ID `< 0x1e00`) needing software cursors.
    pub pre_turing_nvidia: bool,
    /// True on hybrid laptops when the NVIDIA dGPU has physically wired external display outputs.
    pub hybrid_dgpu_has_connected_outputs: bool,
}

/// Planned hardware drop-in, wire line, and optional PRIME offload helper script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandHardwarePlan {
    /// Target configuration style.
    pub style: HyprConfigStyle,
    /// Relative path under `~/.config/hypr/` for the tool-managed hardware drop-in.
    pub hw_dropin_rel_path: String,
    /// Full rendered content of the managed hardware drop-in.
    pub hw_dropin_content: String,
    /// Single line to wire the drop-in from `hyprland.lua` or `hyprland.conf`.
    pub wire_line: String,
    /// Environment variables configured by the hardware drop-in.
    pub env_vars: Vec<(String, String)>,
    /// True when `cursor.no_hardware_cursors = true` is set.
    pub no_hardware_cursors: bool,
    /// Optional `~/.local/bin/debian-prime-run` helper script for hybrid NVIDIA laptops.
    pub prime_run_script: Option<String>,
    /// Plain English hardware rationale notes.
    pub notes: Vec<String>,
}

fn sanitize_dri_by_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("/dev/dri/by-path/")
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
    {
        trimmed.to_owned()
    } else {
        String::new()
    }
}

/// Renders the per-application NVIDIA PRIME render-offload helper script (`~/.local/bin/debian-prime-run`).
pub fn render_debian_prime_run_script() -> String {
    format!(
        "\
#!/bin/sh
{MANAGED_HEADER}
# Per-application NVIDIA PRIME render offload helper for hybrid laptops.
export __NV_PRIME_RENDER_OFFLOAD=1
export __GLX_VENDOR_LIBRARY_NAME=nvidia
export __VK_LAYER_NV_optimus=NVIDIA_only
exec \"$@\"
"
    )
}

/// Plans GPU-aware Hyprland hardware configuration without touching disk.
///
/// Key safety invariants:
/// - Never sets `GBM_BACKEND=nvidia-drm` unconditionally (prevents black screens on hybrid laptops).
/// - Adds `HYPRLAND_NO_RT=1` on single-NVIDIA desktops to avoid `RLIMIT_RTTIME` watchdog kills
///   during DPMS or DisplayPort wake.
/// - On hybrid NVIDIA laptops, keeps global NVIDIA variables out of the compositor environment,
///   configures `AQ_DRM_DEVICES` using stable `/dev/dri/by-path/` paths, and generates
///   `debian-prime-run` for on-demand offload.
/// - Enables `cursor.no_hardware_cursors` only for pre-Turing NVIDIA GPUs.
pub fn plan_hyprland_hardware(opts: &HyprlandHardwareOptions) -> HyprlandHardwarePlan {
    let mut env_vars: Vec<(String, String)> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut no_hardware_cursors = false;
    let mut prime_run_script = None;

    match &opts.gpu {
        GpuProfile::SingleNvidia => {
            env_vars.push(("HYPRLAND_NO_RT".to_owned(), "1".to_owned()));
            notes.push(
                "HYPRLAND_NO_RT=1 avoids kernel RLIMIT_RTTIME kills when nvidia-drm takes over 200 ms on DPMS wake.".to_owned(),
            );
            if opts.nvidia_vaapi_driver_installed {
                env_vars.push(("LIBVA_DRIVER_NAME".to_owned(), "nvidia".to_owned()));
                env_vars.push(("NVD_BACKEND".to_owned(), "direct".to_owned()));
            } else {
                notes.push(
                    "Skipping LIBVA_DRIVER_NAME=nvidia and NVD_BACKEND=direct because nvidia-vaapi-driver is not installed.".to_owned(),
                );
            }
            if opts.glx_needs_nvidia_vendor_override {
                env_vars.push(("__GLX_VENDOR_LIBRARY_NAME".to_owned(), "nvidia".to_owned()));
            }
            env_vars.push(("ELECTRON_OZONE_PLATFORM_HINT".to_owned(), "auto".to_owned()));
            notes.push(
                "Omitting global GBM_BACKEND=nvidia-drm because modern nvidia-utils and libaquamarine15 select GBM automatically.".to_owned(),
            );
            if opts.pre_turing_nvidia {
                no_hardware_cursors = true;
                notes.push(
                    "Pre-Turing NVIDIA GPU detected: disabling hardware cursors for stability."
                        .to_owned(),
                );
            }
        }
        GpuProfile::HybridNvidia {
            igpu_by_path,
            dgpu_by_path,
        } => {
            let igpu = sanitize_dri_by_path(igpu_by_path);
            let dgpu = sanitize_dri_by_path(dgpu_by_path);
            let drm_devices =
                if !igpu.is_empty() && opts.hybrid_dgpu_has_connected_outputs && !dgpu.is_empty() {
                    format!("{igpu}:{dgpu}")
                } else if !igpu.is_empty() {
                    igpu
                } else {
                    String::new()
                };

            if !drm_devices.is_empty() {
                env_vars.push(("AQ_DRM_DEVICES".to_owned(), drm_devices));
            } else {
                notes.push(
                    "Hybrid GPU paths were not valid /dev/dri/by-path/ entries; AQ_DRM_DEVICES was omitted.".to_owned(),
                );
            }

            env_vars.push(("ELECTRON_OZONE_PLATFORM_HINT".to_owned(), "auto".to_owned()));
            prime_run_script = Some(render_debian_prime_run_script());
            notes.push(
                "Hybrid laptop mode: iGPU drives the Hyprland compositor so the NVIDIA dGPU can sleep; use debian-prime-run for per-app offload.".to_owned(),
            );
        }
        GpuProfile::Amd => {
            env_vars.push(("ELECTRON_OZONE_PLATFORM_HINT".to_owned(), "auto".to_owned()));
            notes.push(
                "AMD GPU mode: Mesa radeonsi and libva are selected automatically without forced overrides.".to_owned(),
            );
        }
        GpuProfile::Intel => {
            env_vars.push(("ELECTRON_OZONE_PLATFORM_HINT".to_owned(), "auto".to_owned()));
            notes.push(
                "Intel GPU mode: Mesa and Intel iHD media driver are selected automatically without forced overrides.".to_owned(),
            );
        }
    }

    let (hw_dropin_rel_path, wire_line, hw_dropin_content) = match opts.style {
        HyprConfigStyle::Lua => {
            let mut body = format!(
                "{MANAGED_HEADER_LUA}\n-- Hardware-specific Hyprland 0.57+ Lua configuration generated by debian-update.\n-- `hl` is injected globally by Hyprland's embedded Lua 5.5 runtime.\n\n"
            );
            for (k, v) in &env_vars {
                body.push_str(&format!("hl.env(\"{k}\", \"{v}\")\n"));
            }
            body.push_str(
                "\nhl.config({\n    xwayland = {\n        force_zero_scaling = true,\n    },\n",
            );
            if no_hardware_cursors {
                body.push_str("    cursor = {\n        no_hardware_cursors = true,\n    },\n");
            }
            body.push_str("})\n");
            (
                "modules/debian-update-hw.lua".to_owned(),
                "pcall(require, \"modules.debian-update-hw\")".to_owned(),
                body,
            )
        }
        HyprConfigStyle::Conf => {
            let mut body = format!(
                "{MANAGED_HEADER}\n# Hardware-specific Hyprland configuration generated by debian-update.\n"
            );
            for (k, v) in &env_vars {
                body.push_str(&format!("env = {k},{v}\n"));
            }
            body.push_str("\nxwayland {\n    force_zero_scaling = true\n}\n");
            if no_hardware_cursors {
                body.push_str("\ncursor {\n    no_hardware_cursors = true\n}\n");
            }
            (
                "debian-update-hw.conf".to_owned(),
                "source = ~/.config/hypr/debian-update-hw.conf".to_owned(),
                body,
            )
        }
    };

    HyprlandHardwarePlan {
        style: opts.style,
        hw_dropin_rel_path,
        hw_dropin_content,
        wire_line,
        env_vars,
        no_hardware_cursors,
        prime_run_script,
        notes,
    }
}

// ---------------------------------------------------------------------------
// Sanitized modular Hyprland & companion templates + Noctalia v5 config.toml
// ---------------------------------------------------------------------------

/// Chassis profile controlling `hypridle.conf` power and screen-locking timeouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChassisProfile {
    /// Laptop profile: dim at 150 s, lock at 300 s, DPMS off at 330 s, lock before sleep.
    Laptop,
    /// Desktop / OLED protection profile: respect media/D-Bus inhibitors, DPMS off at 180 s.
    DesktopOled,
}

/// Parameters for rendering the modular sanitized Hyprland template bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandTemplateConfig {
    /// Hardware profile and Lua/Conf syntax options.
    pub hw_options: HyprlandHardwareOptions,
    /// Chassis profile for `hypridle.conf`.
    pub chassis: ChassisProfile,
    /// Keyboard layout read from `/etc/default/keyboard` (defaults to `"us"` if invalid).
    pub kb_layout: String,
    /// Detected lifeline terminal command (for example `"kitty"`, `"foot"`, `"alacritty"`).
    pub terminal: String,
    /// Detected file manager command (for example `"dolphin"`, `"nautilus"`, `"thunar"`).
    pub file_manager: String,
    /// Whether to start `hyprpaper` in `autostart.lua` (false when Noctalia manages wallpaper).
    pub use_hyprpaper: bool,
}

/// One rendered configuration file ready for preview or non-destructive deployment planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedConfigFile {
    /// Relative path under the user's XDG config root (for example `"hypr/hyprland.lua"`).
    pub rel_path: String,
    /// Full UTF-8 file contents.
    pub content: String,
    /// True when owned by `debian-update` (carries managed header); false for user-owned files.
    pub managed: bool,
}

fn sanitize_token(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 32
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b',' | b'+'))
    {
        trimmed.to_owned()
    } else {
        fallback.to_owned()
    }
}

/// Renders the sanitized `hyprlock.conf` template without monitor-specific connectors.
pub fn render_hyprlock_conf() -> String {
    format!(
        "\
{MANAGED_HEADER}
# Generic Hyprlock screen-lock configuration for Debian.

general {{
    hide_cursor = true
    ignore_empty_input = true
}}

background {{
    monitor =
    path = screenshot
    blur_passes = 3
    blur_size = 6
    color = rgb(10, 12, 17)
}}

input-field {{
    monitor =
    size = 280, 48
    outline_thickness = 2
    dots_size = 0.28
    dots_spacing = 0.25
    outer_color = rgb(23, 147, 209)
    inner_color = rgb(18, 21, 28)
    font_color = rgb(235, 240, 248)
    fade_on_empty = false
    placeholder_text = Password
    rounding = 12
    position = 0, -40
    halign = center
    valign = center
}}

label {{
    monitor =
    text = $TIME
    color = rgb(235, 240, 248)
    font_size = 64
    font_family = Inter
    position = 0, 120
    halign = center
    valign = center
}}

label {{
    monitor =
    text = $LAYOUT
    color = rgb(154, 170, 190)
    font_size = 14
    font_family = JetBrains Mono
    position = 0, -100
    halign = center
    valign = center
}}
"
    )
}

/// Renders `hypridle.conf` tailored to either a laptop or a desktop/OLED display profile.
pub fn render_hypridle_conf(chassis: ChassisProfile) -> String {
    match chassis {
        ChassisProfile::Laptop => format!(
            "\
{MANAGED_HEADER}
# Hypridle laptop profile: dim, lock, and suspend display cleanly.

general {{
    lock_cmd = pidof hyprlock || hyprlock
    before_sleep_cmd = loginctl lock-session
    after_sleep_cmd = hyprctl dispatch 'hl.dsp.dpms({{ action = \"on\" }})' || hyprctl dispatch dpms on
    ignore_dbus_inhibit = false
    ignore_systemd_inhibit = false
}}

listener {{
    timeout = 150
    on-timeout = brightnessctl -s set 20%
    on-resume = brightnessctl -r
}}

listener {{
    timeout = 300
    on-timeout = loginctl lock-session
}}

listener {{
    timeout = 330
    on-timeout = hyprctl dispatch 'hl.dsp.dpms({{ action = \"off\" }})' || hyprctl dispatch dpms off
    on-resume = hyprctl dispatch 'hl.dsp.dpms({{ action = \"on\" }})' || hyprctl dispatch dpms on
}}
"
        ),
        ChassisProfile::DesktopOled => format!(
            "\
{MANAGED_HEADER}
# Hypridle desktop and OLED care profile: DPMS sleep while respecting media inhibitors.

general {{
    lock_cmd = pidof hyprlock || hyprlock
    before_sleep_cmd = loginctl lock-session
    after_sleep_cmd = hyprctl dispatch 'hl.dsp.dpms({{ action = \"on\" }})' || hyprctl dispatch dpms on
    ignore_dbus_inhibit = false
    ignore_systemd_inhibit = false
}}

listener {{
    timeout = 180
    on-timeout = hyprctl dispatch 'hl.dsp.dpms({{ action = \"off\" }})' || hyprctl dispatch dpms off
    on-resume = hyprctl dispatch 'hl.dsp.dpms({{ action = \"on\" }})' || hyprctl dispatch dpms on
}}
"
        ),
    }
}

/// Renders the generic `hyprpaper.conf` template without hardcoded monitor connectors.
pub fn render_hyprpaper_conf() -> String {
    format!(
        "\
{MANAGED_HEADER}
# Generic Hyprpaper configuration without monitor-specific connectors.
preload = /usr/share/hypr/wall0.png
wallpaper = ,/usr/share/hypr/wall0.png
splash = false
"
    )
}

/// Renders the modular, sanitized Hyprland configuration and companion templates.
///
/// Contains zero personal monitor connectors, zero personal autostarts, and zero hardcoded
/// usernames or home paths. User-owned files (`modules/monitors.lua`, `modules/user.lua`,
/// or `monitors.conf`, `user.conf`) are marked with `managed = false`.
pub fn render_hyprland_templates(cfg: &HyprlandTemplateConfig) -> Vec<RenderedConfigFile> {
    let hw_plan = plan_hyprland_hardware(&cfg.hw_options);
    let kb_layout = sanitize_token(&cfg.kb_layout, "us");
    let terminal = sanitize_token(&cfg.terminal, "kitty");
    let file_manager = sanitize_token(&cfg.file_manager, "thunar");

    let mut files = Vec::new();

    match cfg.hw_options.style {
        HyprConfigStyle::Lua => {
            files.push(RenderedConfigFile {
                rel_path: "hypr/hyprland.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Modular Hyprland 0.57+ Lua 5.5 entrypoint for universal stock Debian.
-- `hl` is injected globally by Hyprland; optional/user modules use pcall so missing files never block login.

local xdg_cfg = os.getenv(\"XDG_CONFIG_HOME\") or ((os.getenv(\"HOME\") or \"\") .. \"/.config\")
local hypr_dir = xdg_cfg .. \"/hypr\"
package.path = hypr_dir .. \"/?.lua;\" .. hypr_dir .. \"/modules/?.lua;\" .. package.path

local function safe_require(name)
    local ok, err = pcall(require, name)
    if not ok then
        io.stderr:write(\"hyprland.lua: skipped module \" .. name .. \": \" .. tostring(err) .. \"\\n\")
    end
end

safe_require(\"modules.env\")
safe_require(\"modules.debian-update-hw\")
safe_require(\"modules.debian-update-cursor\")
safe_require(\"modules.monitors\")
safe_require(\"modules.input\")
safe_require(\"modules.appearance\")
safe_require(\"modules.animations\")
safe_require(\"modules.rules\")
safe_require(\"modules.gaming\")
safe_require(\"modules.keybinds\")
safe_require(\"modules.autostart\")
safe_require(\"hyprland-gui\")
-- User overrides are loaded last and are never modified by debian-update.
safe_require(\"modules.user\")
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: format!("hypr/{}", hw_plan.hw_dropin_rel_path),
                managed: true,
                content: hw_plan.hw_dropin_content,
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/monitors.lua".to_owned(),
                managed: false,
                content: "\
-- User-owned monitor configuration.
-- Edit this file directly or configure multi-monitor layouts graphically with nwg-displays.
-- Generic fallback equivalent to: monitor = , preferred, auto, 1
hl.monitor({ output = \"\", mode = \"preferred\", position = \"auto\", scale = 1 })
"
                .to_owned(),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/env.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Portable Wayland and XDG session environment for Debian.

local home = os.getenv(\"HOME\") or \"\"
local current_path = os.getenv(\"PATH\") or \"/usr/local/bin:/usr/bin:/bin\"
if home ~= \"\" then
    hl.env(\"PATH\", home .. \"/.local/bin:\" .. current_path)
end

hl.env(\"QT_QPA_PLATFORM\", \"wayland;xcb\")
hl.env(\"GDK_BACKEND\", \"wayland,x11,*\")
hl.env(\"XDG_CURRENT_DESKTOP\", \"Hyprland\")
hl.env(\"XDG_SESSION_TYPE\", \"wayland\")
hl.env(\"XDG_SESSION_DESKTOP\", \"Hyprland\")
hl.env(\"MOZ_ENABLE_WAYLAND\", \"1\")
"
                ),
            });

            let hyprpaper_line = if cfg.use_hyprpaper {
                "    hl.exec_cmd(\"sh -c 'command -v hyprpaper >/dev/null 2>&1 && hyprpaper'\")\n"
            } else {
                "    -- Wallpaper is managed by Noctalia; hyprpaper autostart disabled.\n"
            };

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/autostart.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Clean session infrastructure autostart for Debian (systemd --user manages PipeWire and portals).

hl.on(\"hyprland.start\", function()
    hl.exec_cmd(\"dbus-update-activation-environment --systemd WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE\")
    hl.exec_cmd(\"sh -c '[ -f \\\"$HOME/.Xresources\\\" ] && command -v xrdb >/dev/null 2>&1 && xrdb -merge \\\"$HOME/.Xresources\\\" || true'\")
    -- Noctalia v5 provides its own glass Polkit agent; only start external agents if Noctalia is absent.
    hl.exec_cmd(\"sh -c 'command -v noctalia >/dev/null 2>&1 || systemctl --user is-active -q hyprpolkitagent.service || {{ for p in /usr/libexec/hyprpolkitagent /usr/lib/x86_64-linux-gnu/libexec/hyprpolkitagent /usr/lib/x86_64-linux-gnu/libexec/polkit-kde-authentication-agent-1 /usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1; do [ -x \\\"$p\\\" ] && exec \\\"$p\\\"; done; }}'\")
    hl.exec_cmd(\"sh -c 'command -v hypridle >/dev/null 2>&1 && hypridle'\")
{hyprpaper_line}    hl.exec_cmd(\"sh -c 'command -v noctalia >/dev/null 2>&1 && noctalia'\")
    hl.exec_cmd(\"sh -c 'command -v wl-paste >/dev/null 2>&1 && command -v cliphist >/dev/null 2>&1 && wl-paste --type text --watch cliphist store'\")
    hl.exec_cmd(\"sh -c 'command -v debian-update-tray >/dev/null 2>&1 && ! pgrep -x debian-update-tray >/dev/null && debian-update-tray'\")
end)
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/input.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Keyboard and pointer defaults for Debian.

hl.config({{
    input = {{
        kb_layout = \"{kb_layout}\",
        numlock_by_default = true,
        follow_mouse = 1,
        touchpad = {{
            natural_scroll = true,
        }},
    }},
}})
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/appearance.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Norse Calm Glass / Frost Dark visual defaults aligned with debian-update.

hl.config({{
    general = {{
        gaps_in = 6,
        gaps_out = 12,
        border_size = 2,
        layout = \"dwindle\",
        allow_tearing = false,
        col = {{
            active_border = {{ colors = {{ 0xee00b4d8, 0xee0e3c61 }}, angle = 45 }},
            inactive_border = 0xaa1c2833,
        }},
    }},
    dwindle = {{
        preserve_split = true,
    }},
    decoration = {{
        rounding = 12,
        blur = {{
            enabled = true,
            size = 6,
            passes = 2,
            new_optimizations = true,
            xray = false,
        }},
    }},
    misc = {{
        disable_hyprland_logo = true,
        disable_splash_rendering = true,
        disable_watchdog_warning = true,
        disable_hyprland_guiutils_check = true,
        disable_xdg_env_checks = true,
        force_default_wallpaper = 0,
        background_color = 0x0a0c11,
        vrr = 0,
    }},
    render = {{
        send_content_type = false,
        cm_auto_hdr = 0,
    }},
    ecosystem = {{
        no_update_news = true,
        no_donation_nag = true,
    }},
    cursor = {{
        enable_hyprcursor = true,
    }},
}})
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/animations.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Snappy Hyprland 0.57+ Lua window and workspace animations.

hl.config({{
    animations = {{
        enabled = true,
    }},
}})

hl.curve(\"snappy\", {{ type = \"bezier\", points = {{ {{0.2, 0.8}}, {{0.2, 1.0}} }} }})
hl.curve(\"linear\", {{ type = \"bezier\", points = {{ {{0, 0}}, {{1, 1}} }} }})

hl.animation({{ leaf = \"windows\", enabled = true, speed = 2.5, bezier = \"snappy\", style = \"popin 80%\" }})
hl.animation({{ leaf = \"windowsIn\", enabled = true, speed = 2.5, bezier = \"snappy\", style = \"popin 80%\" }})
hl.animation({{ leaf = \"windowsOut\", enabled = true, speed = 2.0, bezier = \"snappy\", style = \"popin 80%\" }})
hl.animation({{ leaf = \"windowsMove\", enabled = true, speed = 2.5, bezier = \"snappy\" }})
hl.animation({{ leaf = \"fade\", enabled = true, speed = 2.0, bezier = \"snappy\" }})
hl.animation({{ leaf = \"workspaces\", enabled = true, speed = 2.5, bezier = \"snappy\", style = \"slide\" }})
hl.animation({{ leaf = \"border\", enabled = true, speed = 1.5, bezier = \"linear\" }})
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/rules.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Generic layer-shell blur, utility dialog, and low-latency game rules.

hl.layer_rule({{ name = \"noctalia-blur\", match = {{ namespace = \"^noctalia.*$\" }}, blur = true }})
hl.layer_rule({{ name = \"gtk-layer-blur\", match = {{ namespace = \"gtk-layer-shell\" }}, blur = true }})

hl.window_rule({{ name = \"debian-utility-float\", match = {{ class = \"^(nwg-displays|goverlay|faugus.*|ddcui|hyprpolkitagent)$\" }}, float = true }})
hl.window_rule({{ name = \"steam-game-immediate\", match = {{ class = \"^(steam_app_[0-9]+)$\" }}, immediate = true }})
hl.window_rule({{ name = \"gamescope-fullscreen\", match = {{ class = \"^(gamescope.*)$\" }}, fullscreen = true }})
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/gaming.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Vetted Hyprland 0.57+ Lua gaming rules, fullscreen float fix, and guarded session hooks.

-- Automatic game window tagging.
hl.window_rule({{ name = \"game-tag-proton\", match = {{ xdg_tag = \"proton-game\" }}, tag = \"+game\" }})
hl.window_rule({{ name = \"game-tag-steam\", match = {{ initial_class = \"^steam_app_.*$\" }}, tag = \"+game\" }})
hl.window_rule({{ name = \"game-tag-gamescope\", match = {{ class = \"^gamescope$\" }}, tag = \"+game\" }})
hl.window_rule({{ name = \"game-tag-minecraft\", match = {{ class = \"^Minecraft.*$\" }}, tag = \"+game\" }})

-- Verified Hyprland 0.57 core fullscreen rules for game-tagged windows.
hl.window_rule({{
    name = \"game-fullscreen-core\",
    match = {{ tag = \"game\", fullscreen = true }},
    border_size = 0,
    rounding = 0,
    decorate = false,
    opaque = true,
    force_rgbx = true,
    no_anim = true,
    no_blur = true,
    no_dim = true,
    no_shadow = true,
    content = \"game\",
    idle_inhibit = \"always\",
}})

local function has_game_tag(win)
    if not win then
        return false
    end
    if type(win.has_tag) == \"function\" then
        local ok, tagged = pcall(win.has_tag, win, \"game\")
        if ok then
            return tagged == true
        end
    end
    if type(win.tags) == \"table\" then
        for _, tag in ipairs(win.tags) do
            if tag == \"game\" then
                return true
            end
        end
    end
    return false
end

-- Disable floating on game-tagged windows that enter fullscreen.
hl.on(\"window.fullscreen\", function(ev)
    if not ev or not ev.fullscreen then
        return
    end
    local win = ev.window or ev
    if has_game_tag(win) and win.floating then
        if type(win.set_floating) == \"function\" then
            pcall(win.set_floating, win, false)
        elseif win.address then
            hl.exec_cmd(\"hyprctl dispatch settiled address:\" .. tostring(win.address))
        end
    end
end)

local function read_power_profile()
    local handle = io.popen(\"command -v powerprofilesctl >/dev/null 2>&1 && powerprofilesctl get 2>/dev/null\")
    if not handle then
        return nil
    end
    local out = handle:read(\"*l\")
    handle:close()
    if not out then
        return nil
    end
    return out:match(\"^%s*([a-zA-Z0-9_-]+)%s*$\")
end

local function set_power_profile(profile)
    if not profile or not profile:match(\"^[a-zA-Z0-9_-]+$\") then
        return
    end
    hl.exec_cmd(\"sh -c 'command -v powerprofilesctl >/dev/null 2>&1 && powerprofilesctl set \" .. profile .. \" || true'\")
end

-- Guarded game session tracking: auto-DND only when Noctalia is running, and
-- powerprofilesctl capture/restore of the user's previous profile when installed.
local function trackTaggedWindows()
    local active_games = {{}}
    local active_count = 0
    local saved_power_profile = nil

    local function enter_game_mode()
        hl.exec_cmd(\"sh -c 'pgrep -x noctalia >/dev/null 2>&1 && noctalia msg dnd on || true'\")
        if saved_power_profile == nil then
            local current = read_power_profile()
            if current then
                saved_power_profile = current
                if current ~= \"performance\" then
                    set_power_profile(\"performance\")
                end
            end
        end
    end

    local function leave_game_mode()
        hl.exec_cmd(\"sh -c 'pgrep -x noctalia >/dev/null 2>&1 && noctalia msg dnd off || true'\")
        if saved_power_profile ~= nil then
            local prev = saved_power_profile
            saved_power_profile = nil
            set_power_profile(prev)
        end
    end

    local function window_key(win)
        if not win then
            return nil
        end
        if win.address then
            return tostring(win.address)
        end
        if win.id then
            return tostring(win.id)
        end
        return nil
    end

    hl.on(\"window.open\", function(ev)
        local win = (ev and ev.window) or ev
        if not has_game_tag(win) then
            return
        end
        local key = window_key(win)
        if key and not active_games[key] then
            active_games[key] = true
            active_count = active_count + 1
            if active_count == 1 then
                enter_game_mode()
            end
        end
    end)

    hl.on(\"window.close\", function(ev)
        local win = (ev and ev.window) or ev
        local key = window_key(win)
        if key and active_games[key] then
            active_games[key] = nil
            active_count = math.max(0, active_count - 1)
            if active_count == 0 then
                leave_game_mode()
            end
        end
    end)
end

trackTaggedWindows()

-- Optional pure-Lua user overrides loader (~/.config/hypr/game-overrides.tsv).
-- Format per line: <class_regex><TAB><comma-or-space-separated flags: game, no_vrr>
local function load_game_overrides()
    local xdg_cfg = os.getenv(\"XDG_CONFIG_HOME\") or ((os.getenv(\"HOME\") or \"\") .. \"/.config\")
    local path = xdg_cfg .. \"/hypr/game-overrides.tsv\"
    local f = io.open(path, \"r\")
    if not f then
        return
    end
    local idx = 0
    for line in f:lines() do
        local trimmed = line:match(\"^%s*(.-)%s*$\")
        if trimmed ~= \"\" and trimmed:sub(1, 1) ~= \"#\" then
            local pattern, flags = trimmed:match(\"^([^\\t]+)\\t(.+)$\")
            if pattern and flags then
                idx = idx + 1
                for flag in flags:gmatch(\"[^,%s]+\") do
                    if flag == \"game\" then
                        hl.window_rule({{
                            name = \"game-override-tag-\" .. tostring(idx),
                            match = {{ class = pattern }},
                            tag = \"+game\",
                        }})
                    elseif flag == \"no_vrr\" then
                        hl.window_rule({{
                            name = \"game-override-novrr-\" .. tostring(idx),
                            match = {{ class = pattern }},
                            no_vrr = true,
                        }})
                    end
                end
            end
        end
    end
    f:close()
end

load_game_overrides()
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/keybinds.lua".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER_LUA}
-- Core portable Hyprland 0.57+ Lua keybindings for Debian + Noctalia.

local terminal = \"{terminal}\"
local file_manager = \"{file_manager}\"
local browser_cmd = \"sh -c 'b=$(xdg-settings get default-web-browser 2>/dev/null || true); if [ -n \\\"$b\\\" ] && command -v gtk-launch >/dev/null 2>&1; then exec gtk-launch \\\"$b\\\"; fi; for c in google-chrome-stable google-chrome firefox firefox-esr chromium brave-browser librewolf; do command -v \\\"$c\\\" >/dev/null 2>&1 && exec \\\"$c\\\"; done'\"
local screenshot_cmd = \"sh -c 'command -v noctalia >/dev/null 2>&1 && noctalia msg screenshot-annotate || (grim -g \\\"$(slurp)\\\" - | wl-copy)'\"

-- Core System & Shell Launchers
hl.bind(\"SUPER + Q\", hl.dsp.exec_cmd(terminal))
hl.bind(\"SUPER + RETURN\", hl.dsp.exec_cmd(terminal))
hl.bind(\"SUPER + W\", hl.dsp.window.close())
hl.bind(\"SUPER + SHIFT + K\", hl.dsp.window.close())
hl.bind(\"SUPER + E\", hl.dsp.exec_cmd(file_manager))
hl.bind(\"SUPER + B\", hl.dsp.exec_cmd(browser_cmd))
hl.bind(\"SUPER + U\", hl.dsp.exec_cmd(terminal .. \" -e debian-update\"))
hl.bind(\"SUPER + SPACE\", hl.dsp.exec_cmd(\"noctalia msg panel-toggle launcher\"))
hl.bind(\"SUPER + N\", hl.dsp.exec_cmd(\"noctalia msg panel-toggle control-center\"))
hl.bind(\"SUPER + CTRL + C\", hl.dsp.exec_cmd(\"noctalia msg panel-toggle control-center\"))
hl.bind(\"SUPER + I\", hl.dsp.exec_cmd(\"noctalia msg settings-toggle\"))
hl.bind(\"SUPER + L\", hl.dsp.exec_cmd(\"hyprlock\"))
hl.bind(\"SUPER + M\", hl.dsp.exec_cmd(\"sh -c 'command -v hyprshutdown >/dev/null 2>&1 && hyprshutdown || hyprctl dispatch exit'\"))
hl.bind(\"SUPER + V\", hl.dsp.window.float({{ action = \"toggle\" }}))
hl.bind(\"SUPER + F\", hl.dsp.window.fullscreen({{ action = \"toggle\" }}))
hl.bind(\"Print\", hl.dsp.exec_cmd(screenshot_cmd))
hl.bind(\"SUPER + SHIFT + S\", hl.dsp.exec_cmd(screenshot_cmd))

-- Mouse Window Control (Left-click drag to move, Right-click drag to resize)
hl.bind(\"SUPER + mouse:272\", hl.dsp.window.drag(), {{ mouse = true }})
hl.bind(\"SUPER + mouse:273\", hl.dsp.window.resize(), {{ mouse = true }})

-- Keyboard Window Resizing (SUPER + CTRL + Arrow keys)
hl.bind(\"SUPER + CTRL + right\", hl.dsp.window.resize({{ x = 30, y = 0, relative = true }}), {{ repeating = true }})
hl.bind(\"SUPER + CTRL + left\", hl.dsp.window.resize({{ x = -30, y = 0, relative = true }}), {{ repeating = true }})
hl.bind(\"SUPER + CTRL + up\", hl.dsp.window.resize({{ x = 0, y = -30, relative = true }}), {{ repeating = true }})
hl.bind(\"SUPER + CTRL + down\", hl.dsp.window.resize({{ x = 0, y = 30, relative = true }}), {{ repeating = true }})

-- Move window focus (ALT + Arrow keys)
hl.bind(\"ALT + left\", hl.dsp.focus({{ direction = \"left\" }}))
hl.bind(\"ALT + right\", hl.dsp.focus({{ direction = \"right\" }}))
hl.bind(\"ALT + up\", hl.dsp.focus({{ direction = \"up\" }}))
hl.bind(\"ALT + down\", hl.dsp.focus({{ direction = \"down\" }}))

-- Move windows within screen (SUPER + Arrow keys)
hl.bind(\"SUPER + left\", hl.dsp.window.move({{ direction = \"left\" }}))
hl.bind(\"SUPER + right\", hl.dsp.window.move({{ direction = \"right\" }}))
hl.bind(\"SUPER + up\", hl.dsp.window.move({{ direction = \"up\" }}))
hl.bind(\"SUPER + down\", hl.dsp.window.move({{ direction = \"down\" }}))

-- Move active window across monitors (SUPER + SHIFT + Arrow keys)
hl.bind(\"SUPER + SHIFT + left\", hl.dsp.window.move({{ monitor = \"left\" }}))
hl.bind(\"SUPER + SHIFT + right\", hl.dsp.window.move({{ monitor = \"right\" }}))
hl.bind(\"SUPER + SHIFT + up\", hl.dsp.window.move({{ monitor = \"up\" }}))
hl.bind(\"SUPER + SHIFT + down\", hl.dsp.window.move({{ monitor = \"down\" }}))

-- Media and brightness keys
hl.bind(\"XF86AudioRaiseVolume\", hl.dsp.exec_cmd(\"wpctl set-volume -l 1.5 @DEFAULT_AUDIO_SINK@ 5%+\"), {{ repeating = true, locked = true }})
hl.bind(\"XF86AudioLowerVolume\", hl.dsp.exec_cmd(\"wpctl set-volume @DEFAULT_AUDIO_SINK@ 5%-\"), {{ repeating = true, locked = true }})
hl.bind(\"XF86AudioMute\", hl.dsp.exec_cmd(\"wpctl set-mute @DEFAULT_AUDIO_SINK@ toggle\"), {{ locked = true }})
hl.bind(\"XF86AudioPlay\", hl.dsp.exec_cmd(\"playerctl play-pause\"), {{ locked = true }})
hl.bind(\"XF86AudioNext\", hl.dsp.exec_cmd(\"playerctl next\"), {{ locked = true }})
hl.bind(\"XF86AudioPrev\", hl.dsp.exec_cmd(\"playerctl previous\"), {{ locked = true }})
hl.bind(\"XF86MonBrightnessUp\", hl.dsp.exec_cmd(\"brightnessctl set 5%+\"), {{ repeating = true, locked = true }})
hl.bind(\"XF86MonBrightnessDown\", hl.dsp.exec_cmd(\"brightnessctl set 5%-\"), {{ repeating = true, locked = true }})

-- Workspaces 1 through 9
for ws = 1, 9 do
    hl.bind(\"SUPER + \" .. tostring(ws), hl.dsp.focus({{ workspace = tostring(ws) }}))
    hl.bind(\"SUPER + SHIFT + \" .. tostring(ws), hl.dsp.window.move({{ workspace = tostring(ws) }}))
end
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/modules/user.lua".to_owned(),
                managed: false,
                content: "\
-- User-owned Hyprland overrides.
-- Loaded last by hyprland.lua and never overwritten by debian-update.
"
                .to_owned(),
            });
        }
        HyprConfigStyle::Conf => {
            let hyprpaper_conf_line = if cfg.use_hyprpaper {
                "exec-once = sh -c 'command -v hyprpaper >/dev/null 2>&1 && hyprpaper'\n"
            } else {
                "# Wallpaper is managed by Noctalia; hyprpaper autostart disabled.\n"
            };
            files.push(RenderedConfigFile {
                rel_path: "hypr/hyprland.conf".to_owned(),
                managed: true,
                content: format!(
                    "\
{MANAGED_HEADER}
# Modular classic Hyprland configuration for Debian + Noctalia v5.
source = ~/.config/hypr/debian-update-hw.conf
source = ~/.config/hypr/monitors.conf

env = QT_QPA_PLATFORM,wayland;xcb
env = GDK_BACKEND,wayland,x11,*
env = XDG_CURRENT_DESKTOP,Hyprland
env = XDG_SESSION_TYPE,wayland
env = XDG_SESSION_DESKTOP,Hyprland
env = MOZ_ENABLE_WAYLAND,1

exec-once = dbus-update-activation-environment --systemd WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE
exec-once = sh -c 'command -v noctalia >/dev/null 2>&1 || systemctl --user is-active -q hyprpolkitagent.service || {{ for p in /usr/libexec/hyprpolkitagent /usr/lib/x86_64-linux-gnu/libexec/hyprpolkitagent /usr/lib/x86_64-linux-gnu/libexec/polkit-kde-authentication-agent-1 /usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1; do [ -x \"$p\" ] && exec \"$p\"; done; }}'
exec-once = sh -c 'command -v hypridle >/dev/null 2>&1 && hypridle'
{hyprpaper_conf_line}exec-once = sh -c 'command -v noctalia >/dev/null 2>&1 && noctalia'
exec-once = sh -c 'command -v wl-paste >/dev/null 2>&1 && command -v cliphist >/dev/null 2>&1 && wl-paste --type text --watch cliphist store'
exec-once = debian-update-tray

general {{
    gaps_in = 6
    gaps_out = 12
    border_size = 2
    layout = dwindle
    allow_tearing = false
    col.active_border = rgba(00b4d8ee) rgba(0e3c61ee) 45deg
    col.inactive_border = rgba(1c2833aa)
}}

dwindle {{
    preserve_split = true
}}

decoration {{
    rounding = 12
    blur {{
        enabled = true
        size = 6
        passes = 2
        new_optimizations = true
        xray = false
    }}
}}

animations {{
    enabled = true
    bezier = snappy, 0.2, 0.8, 0.2, 1.0
    bezier = linear, 0.0, 0.0, 1.0, 1.0
    animation = windows, 1, 2.5, snappy, popin 80%
    animation = windowsIn, 1, 2.5, snappy, popin 80%
    animation = windowsOut, 1, 2.0, snappy, popin 80%
    animation = windowsMove, 1, 2.5, snappy
    animation = fade, 1, 2.0, snappy
    animation = workspaces, 1, 2.5, snappy, slide
    animation = border, 1, 1.5, linear
}}

misc {{
    disable_hyprland_logo = true
    disable_splash_rendering = true
    disable_watchdog_warning = true
    disable_hyprland_guiutils_check = true
    disable_xdg_env_checks = true
    force_default_wallpaper = 0
    background_color = 0x0a0c11
    vrr = 0
}}

render {{
    send_content_type = false
    cm_auto_hdr = 0
}}

ecosystem {{
    no_update_news = true
    no_donation_nag = true
}}

cursor {{
    enable_hyprcursor = true
}}

input {{
    kb_layout = {kb_layout}
    numlock_by_default = true
    follow_mouse = 1
    touchpad {{
        natural_scroll = true
    }}
}}

bind = SUPER, Q, exec, {terminal}
bind = SUPER, Return, exec, {terminal}
bind = SUPER, W, killactive,
bind = SUPER SHIFT, K, killactive,
bind = SUPER, E, exec, {file_manager}
bind = SUPER, U, exec, {terminal} -e debian-update
bind = SUPER, Space, exec, noctalia msg panel-toggle launcher
bind = SUPER, N, exec, noctalia msg panel-toggle control-center
bind = SUPER, I, exec, noctalia msg settings-toggle
bind = SUPER, L, exec, hyprlock
bind = SUPER, M, exit,
bind = SUPER, V, togglefloating,
bind = SUPER, F, fullscreen,
bindm = SUPER, mouse:272, movewindow
bindm = SUPER, mouse:273, resizewindow

bind = SUPER, 1, workspace, 1
bind = SUPER, 2, workspace, 2
bind = SUPER, 3, workspace, 3
bind = SUPER, 4, workspace, 4
bind = SUPER, 5, workspace, 5
bind = SUPER, 6, workspace, 6
bind = SUPER, 7, workspace, 7
bind = SUPER, 8, workspace, 8
bind = SUPER, 9, workspace, 9
bind = SUPER SHIFT, 1, movetoworkspace, 1
bind = SUPER SHIFT, 2, movetoworkspace, 2
bind = SUPER SHIFT, 3, movetoworkspace, 3
bind = SUPER SHIFT, 4, movetoworkspace, 4
bind = SUPER SHIFT, 5, movetoworkspace, 5
bind = SUPER SHIFT, 6, movetoworkspace, 6
bind = SUPER SHIFT, 7, movetoworkspace, 7
bind = SUPER SHIFT, 8, movetoworkspace, 8
bind = SUPER SHIFT, 9, movetoworkspace, 9

# User overrides loaded last and never modified by debian-update.
source = ~/.config/hypr/user.conf
"
                ),
            });

            files.push(RenderedConfigFile {
                rel_path: format!("hypr/{}", hw_plan.hw_dropin_rel_path),
                managed: true,
                content: hw_plan.hw_dropin_content,
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/monitors.conf".to_owned(),
                managed: false,
                content: "\
# User-owned monitor configuration.
# Edit directly or manage graphically with nwg-displays.
monitor = , preferred, auto, 1
"
                .to_owned(),
            });

            files.push(RenderedConfigFile {
                rel_path: "hypr/user.conf".to_owned(),
                managed: false,
                content: "\
# User-owned Hyprland overrides.
# Loaded last by hyprland.conf and never overwritten by debian-update.
"
                .to_owned(),
            });
        }
    }

    files.push(RenderedConfigFile {
        rel_path: "hypr/hyprlock.conf".to_owned(),
        managed: true,
        content: render_hyprlock_conf(),
    });
    files.push(RenderedConfigFile {
        rel_path: "hypr/hypridle.conf".to_owned(),
        managed: true,
        content: render_hypridle_conf(cfg.chassis),
    });
    files.push(RenderedConfigFile {
        rel_path: "hypr/hyprpaper.conf".to_owned(),
        managed: true,
        content: render_hyprpaper_conf(),
    });

    files
}

/// Discovers `.desktop` application IDs in `applications_dir` (for example `/usr/share/applications`).
///
/// Returns sorted desktop IDs with the `.desktop` suffix stripped, skipping symlinks and non-files.
pub fn discover_desktop_entries(applications_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(applications_dir) else {
        return Vec::new();
    };
    let mut ids = BTreeSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(stem) = file_name.strip_suffix(".desktop")
            && !stem.is_empty()
            && stem
                .bytes()
                .all(|b| b >= 0x20 && b != 0x7f && b != b'"' && b != b'\\')
        {
            ids.insert(stem.to_owned());
        }
    }
    ids.into_iter().collect()
}

/// Options for rendering the sanitized Noctalia v5 `config.toml` template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoctaliaConfigOptions {
    /// Path to the white Debian Open Use swirl SVG logo.
    pub logo_path: String,
    /// UI scale formatted as a TOML decimal (defaults to `"1.15"`).
    pub ui_scale: String,
    /// Privacy-first geolocation toggle (defaults to `false`).
    pub auto_locate: bool,
    /// Prefer KDE Konsole (`org.kde.konsole`) over `kitty` when selecting the docked terminal pin.
    pub prefer_kde_terminal: bool,
    /// Discovered `.desktop` application IDs used to filter dock pins so dead pins never appear.
    pub discovered_desktop_ids: Vec<String>,
}

impl Default for NoctaliaConfigOptions {
    fn default() -> Self {
        Self {
            logo_path: NOCTALIA_DEBIAN_LOGO_PATH.to_owned(),
            ui_scale: "1.15".to_owned(),
            auto_locate: false,
            prefer_kde_terminal: false,
            discovered_desktop_ids: Vec::new(),
        }
    }
}

const NOCTALIA_TERMINAL_PINS_DEFAULT: &[&str] = &["kitty", "foot", "alacritty", "org.kde.konsole"];
const NOCTALIA_TERMINAL_PINS_KDE: &[&str] = &["org.kde.konsole", "kitty", "foot", "alacritty"];

/// Candidate desktop IDs grouped by role; at most one installed app per role is pinned in the dock.
const NOCTALIA_PIN_ROLES: &[&[&str]] = &[
    NOCTALIA_TERMINAL_PINS_DEFAULT,
    &["org.kde.dolphin", "org.gnome.Nautilus", "thunar"],
    &[
        "firefox-esr",
        "firefox",
        "org.mozilla.firefox",
        "chromium",
        "google-chrome-stable",
        "google-chrome",
    ],
    &["debian-update-gui", "debian-update"],
];

fn select_pinned_desktop_ids(discovered: &[String], prefer_kde_terminal: bool) -> Vec<String> {
    let available: BTreeSet<&str> = discovered.iter().map(String::as_str).collect();
    let terminal_candidates = if prefer_kde_terminal {
        NOCTALIA_TERMINAL_PINS_KDE
    } else {
        NOCTALIA_TERMINAL_PINS_DEFAULT
    };
    let mut pinned = Vec::new();
    for role_candidates in std::iter::once(&terminal_candidates).chain(NOCTALIA_PIN_ROLES[1..].iter())
    {
        if let Some(&chosen) = role_candidates
            .iter()
            .find(|&&cand| available.contains(cand))
        {
            pinned.push(chosen.to_owned());
        }
    }
    pinned
}

fn sanitize_toml_string(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && !trimmed.contains('"')
        && !trimmed.contains('\\')
        && trimmed.bytes().all(|b| b >= 0x20 && b != 0x7f)
    {
        trimmed.to_owned()
    } else {
        fallback.to_owned()
    }
}

fn sanitize_scale(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(val) = trimmed.parse::<f64>()
        && val.is_finite()
        && (0.5..=3.0).contains(&val)
    {
        if trimmed.contains('.') {
            trimmed.to_owned()
        } else {
            format!("{val:.1}")
        }
    } else {
        "1.0".to_owned()
    }
}

/// Renders a sanitized Noctalia v5 `config.toml` (`config_version = 20`) for Debian.
///
/// Uses the Tokyo-Night glass bar/dock aesthetic, Debian-packaged fonts (`Inter`),
/// the license-clean white Debian Open Use swirl logo, privacy-safe `auto_locate = false`,
/// `ui_scale = 1.15`, built-in Polkit agent, translucent settings window, and dynamically
/// filtered generic Debian dock pins verified against `opts.discovered_desktop_ids`.
pub fn render_noctalia_config(opts: &NoctaliaConfigOptions) -> String {
    let logo_path = sanitize_toml_string(&opts.logo_path, NOCTALIA_DEBIAN_LOGO_PATH);
    let ui_scale = sanitize_scale(&opts.ui_scale);
    let pinned = select_pinned_desktop_ids(&opts.discovered_desktop_ids, opts.prefer_kde_terminal);
    let pinned_toml = if pinned.is_empty() {
        "[]".to_owned()
    } else {
        let items: Vec<String> = pinned.iter().map(|id| format!("\"{id}\"")).collect();
        format!("[ {} ]", items.join(", "))
    };
    let auto_locate = if opts.auto_locate { "true" } else { "false" };

    format!(
        "\
{MANAGED_HEADER} (template v2)
# Sanitized Noctalia v5 configuration for Debian testing/sid.
config_version = 20

[accessibility]
ui_scale = {ui_scale}

[audio]
enable_notification_sounds = false
enable_overdrive = true
enable_power_sounds = false

[bar.default]
background_opacity = 0.30
contact_shadow = true
font_scale = 1.25
font_weight = 600
margin_ends = 0
panel_overlap = 0
radius = 0
scale = {ui_scale}
thickness = 42
start = [ \"launcher\", \"workspaces\", \"media\" ]
end = [ \"tray\", \"notifications\", \"clipboard\", \"network\", \"bluetooth\", \"volume\", \"brightness\", \"battery\", \"control-center\", \"session\" ]

[brightness]
enable_ddcutil = true

[calendar]
dedupe_events = true
enabled = false

[dock]
enabled = true
active_monitor_only = true
background_opacity = 0.29
cross_axis_padding = 6
icon_size = 54
inactive_opacity = 1.0
inactive_scale = 1.0
launcher_custom_image = \"{logo_path}\"
launcher_custom_image_colorize = false
launcher_position = \"start\"
magnification_scale = 1.05
main_axis_padding = 15
margin_edge = 6
margin_ends = 6
radius = 26
show_dots = true
pinned = {pinned_toml}

[location]
auto_locate = {auto_locate}

[notification]
background_opacity = 0.72
border = true
border_color = \"outline_variant\"

[osd]
background_opacity = 0.65

[osd.kinds]
privacy = false

[plugins]
auto_update = \"none\"
enabled = []

[shell]
font_family = \"Inter\"
settings_window_translucent = true
polkit_agent = true

[shell.animation]
speed = 2.0

[shell.panel]
transparency_mode = \"glass\"

[theme]
builtin = \"Tokyo-Night\"
pure_black_dark = false

[widget.clock]
font_weight = 700
scale = 1.1

[widget.launcher]
custom_image = \"{logo_path}\"
custom_image_colorize = false
scale = 1.2

[widget.network]
show_label = false

[widget.tray]
scale = 1.25
"
    )
}

/// Curated configuration profile metadata for apps that ship one-click curated configs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CuratedConfigProfile {
    /// Canonical profile identifier (`"hyprland-noctalia"`, `"mangohud"`, `"gamemode"`, `"ananicy-cpp"`, `"scx"`).
    pub id: &'static str,
    /// Human-readable modal title.
    pub title: &'static str,
    /// Concise subtitle describing what the curated configuration provides.
    pub subtitle: &'static str,
    /// Target file paths modified or deployed by this profile.
    pub target_paths: &'static [&'static str],
    /// Short summary lines describing the key settings applied.
    pub highlights: &'static [&'static str],
    /// Backup and safety guarantee shown in the preview modal.
    pub backup_note: &'static str,
    /// True when the config writes to `$HOME/.config` (unprivileged); false for helper-managed system configs.
    pub user_space: bool,
}

const CURATED_CONFIG_PROFILES: &[CuratedConfigProfile] = &[
    CuratedConfigProfile {
        id: "hyprland-noctalia",
        title: "Hyprland + Noctalia v5 Curated Config",
        subtitle: "Opinionated modular Hyprland 0.57+ Lua session paired with Noctalia v5 glass shell and Debian Fastfetch.",
        target_paths: &[
            "~/.config/hypr/hyprland.lua",
            "~/.config/hypr/modules/{env,appearance,animations,keybinds,gaming,rules,autostart}.lua",
            "~/.config/noctalia/config.toml",
            "~/.config/fastfetch/config.jsonc",
        ],
        highlights: &[
            "Noctalia v5 (config_version = 20): glass bar/dock, ui_scale = 1.15, built-in Polkit agent, Tokyo-Night theme",
            "Generic Debian dock pins filtered to installed apps only (no dead pins)",
            "Keeps ~/.config/hypr/modules/user.lua and monitors.lua untouched",
        ],
        backup_note: "Existing user files are backed up with a timestamped .bak-<timestamp> copy before writing. Personal overrides (user.lua, monitors.lua) are never overwritten.",
        user_space: true,
    },
    CuratedConfigProfile {
        id: "mangohud",
        title: "MangoHud Curated Gaming Config",
        subtitle: "Clean horizontal gaming HUD matching Norse Calm Glass (toggle with Right Shift + F12).",
        target_paths: &["~/.config/MangoHud/MangoHud.conf"],
        highlights: &[
            "Displays FPS, frametime graph, GPU/CPU temperature & load, and VRAM usage",
            "Compact top-left layout with calm background opacity (0.55) and no neon clutter",
            "Works natively for both 64-bit and 32-bit Vulkan/OpenGL games",
        ],
        backup_note: "If ~/.config/MangoHud/MangoHud.conf already exists, a timestamped .bak-<timestamp> backup is created before writing.",
        user_space: true,
    },
    CuratedConfigProfile {
        id: "gamemode",
        title: "GameMode Curated Config",
        subtitle: "Low-latency CPU governor, process renice, and I/O priority defaults while games are running.",
        target_paths: &["~/.config/gamemode.ini"],
        highlights: &[
            "Applies renice=10, ioprio=0, and performance CPU governor on game launch",
            "Automatically restores default power profile when the game exits",
        ],
        backup_note: "If ~/.config/gamemode.ini already exists, a timestamped .bak-<timestamp> backup is created before writing.",
        user_space: true,
    },
    CuratedConfigProfile {
        id: "ananicy-cpp",
        title: "Ananicy-Cpp + CachyOS Rules",
        subtitle: "Sync GPG-verified CachyOS process priority rules for games and desktop shells.",
        target_paths: &["/etc/ananicy.d/", "/lib/systemd/system/ananicy-cpp.service"],
        highlights: &[
            "Installs/refreshes repackaged CachyOS ananicy-cpp rules via the privileged helper",
            "Enables ananicy-cpp.service with zero manual editing",
        ],
        backup_note: "Managed cleanly via Debian APT packaging so existing local overrides under /etc/ananicy.d/ are preserved.",
        user_space: false,
    },
    CuratedConfigProfile {
        id: "scx",
        title: "SCX Scheduler Profile",
        subtitle: "Configure recommended BPF sched_ext userspace scheduler (scx_lavd / scx_bpfland) for gaming latency.",
        target_paths: &["/etc/default/scx", "/lib/systemd/system/scx.service"],
        highlights: &[
            "Installs/refreshes GPG-verified CachyOS scx-scheds via the privileged helper",
            "Verifies kernel CONFIG_SCHED_CLASS_EXT support before enabling scx.service",
        ],
        backup_note: "Managed via Debian APT packaging and dpkg conffile prompts so existing /etc/default/scx edits are never silently lost.",
        user_space: false,
    },
];

/// Returns the curated configuration profile for `app_id`, if one is available.
///
/// Maps `"hyprland"` and `"noctalia"` to the unified `"hyprland-noctalia"` profile.
pub fn curated_config_profile(app_id: &str) -> Option<&'static CuratedConfigProfile> {
    let canonical = match app_id {
        "hyprland" | "noctalia" | "hyprland-noctalia" => "hyprland-noctalia",
        other => other,
    };
    CURATED_CONFIG_PROFILES.iter().find(|p| p.id == canonical)
}

/// Renders a calm, readable `~/.config/MangoHud/MangoHud.conf` matching Norse Calm Glass.
pub fn render_mangohud_config() -> String {
    format!(
        "\
{MANAGED_HEADER}
# Norse Calm Glass gaming HUD preset (toggle with Right Shift + F12).
legacy_layout=0
horizontal
horizontal_stretch=0
position=top-left
round_corners=8
background_alpha=0.55
font_size=20
toggle_hud=Shift_R+F12

fps
frametime=0
frame_timing=1
gpu_stats
gpu_temp
gpu_load_change
vram
cpu_stats
cpu_temp
ram
"
    )
}

/// Renders a clean `~/.config/gamemode.ini` with low-latency gaming defaults.
pub fn render_gamemode_config() -> String {
    format!(
        "\
{MANAGED_HEADER}
# Curated GameMode defaults for Debian testing/sid.
[general]
reaper_freq=5
desiredgov=performance
defaultgov=schedutil
igpu_desiredgov=powersave
softrealtime=auto
renice=10
ioprio=0
inhibit_screensaver=1
"
    )
}

/// Renders the user-space config file(s) for a curated app (`"mangohud"` or `"gamemode"`).
pub fn render_curated_app_user_configs(app_id: &str) -> Result<Vec<RenderedConfigFile>, String> {
    match app_id {
        "mangohud" => Ok(vec![RenderedConfigFile {
            rel_path: "MangoHud/MangoHud.conf".to_owned(),
            managed: true,
            content: render_mangohud_config(),
        }]),
        "gamemode" => Ok(vec![RenderedConfigFile {
            rel_path: "gamemode.ini".to_owned(),
            managed: true,
            content: render_gamemode_config(),
        }]),
        other => Err(format!(
            "No user-space curated config template is defined for '{other}'."
        )),
    }
}

fn fastfetch_logo_source(kind: DistroKind) -> Option<&'static str> {
    match kind {
        DistroKind::Kubuntu => Some("kubuntu"),
        DistroKind::Xubuntu => Some("xubuntu"),
        DistroKind::Lubuntu => Some("lubuntu"),
        DistroKind::UbuntuMate => Some("ubuntu_mate"),
        DistroKind::UbuntuBudgie => Some("ubuntu_budgie"),
        DistroKind::UbuntuCinnamon => Some("ubuntu_cinnamon"),
        DistroKind::UbuntuStudio => Some("ubuntu_studio"),
        DistroKind::Edubuntu => Some("edubuntu"),
        DistroKind::UbuntuUnity => Some("ubuntu_unity"),
        DistroKind::UbuntuKylin => Some("ubuntu_kylin"),
        DistroKind::LinuxMint | DistroKind::Lmde => Some("linuxmint"),
        DistroKind::PopOs => Some("pop"),
        DistroKind::Zorin => Some("zorin"),
        _ => None,
    }
}

/// Renders a universal Fastfetch `config.jsonc` tailored to `kind`.
///
/// On Debian-family hosts, uses the official 256x256 `desktop-base` Debian swirl PNG via the
/// Kitty graphics protocol. On Ubuntu-family hosts (`Ubuntu`, official flavors, `LinuxMint`,
/// `PopOs`, `Zorin`) and `Lmde`, omits the Debian-only `desktop-base` path and uses Fastfetch's
/// `"auto"` backend with an explicit distro `"source"` where needed (e.g. `"kubuntu"`) and a
/// matching key accent color.
pub fn render_fastfetch_config_for_distro(kind: DistroKind) -> String {
    let key_color = match kind {
        DistroKind::Ubuntu
        | DistroKind::UbuntuMate
        | DistroKind::UbuntuStudio
        | DistroKind::UbuntuCinnamon
        | DistroKind::UbuntuUnity
        | DistroKind::UbuntuKylin
        | DistroKind::Edubuntu => "38;2;233;84;32",
        DistroKind::Kubuntu | DistroKind::Xubuntu | DistroKind::Lubuntu | DistroKind::UbuntuBudgie => {
            "38;2;0;121;193"
        }
        DistroKind::LinuxMint | DistroKind::Lmde => "38;2;135;194;68",
        DistroKind::PopOs => "38;2;72;185;199",
        DistroKind::Zorin => "38;2;21;166;240",
        _ => "38;2;215;10;83",
    };

    let logo_block = if let Some(source) = fastfetch_logo_source(kind) {
        format!(
            "  \"logo\": {{\n    \"type\": \"auto\",\n    \"source\": \"{source}\",\n    \"padding\": {{\n      \"top\": 1,\n      \"left\": 2,\n      \"right\": 3\n    }}\n  }},"
        )
    } else if kind.is_ubuntu_family() {
        "  \"logo\": {\n    \"type\": \"auto\",\n    \"padding\": {\n      \"top\": 1,\n      \"left\": 2,\n      \"right\": 3\n    }\n  },".to_owned()
    } else {
        format!(
            "  \"logo\": {{\n    \"type\": \"kitty\",\n    \"source\": \"{FASTFETCH_DEBIAN_LOGO_PATH}\",\n    \"height\": 15,\n    \"padding\": {{\n      \"top\": 1,\n      \"left\": 2,\n      \"right\": 3\n    }}\n  }},"
        )
    };

    format!(
        "\
{MANAGED_HEADER_JSONC}
{{
  \"$schema\": \"https://github.com/fastfetch-cli/fastfetch/raw/dev/doc/json_schema.json\",
{logo_block}
  \"modules\": [
    {{
      \"type\": \"title\",
      \"format\": \"{{#{key_color}}}{{1}}{{#{key_color}}}@{{#{key_color}}}{{2}}{{#}}\"
    }},
    {{
      \"type\": \"os\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"host\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"kernel\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"uptime\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"command\",
      \"key\": \"OS Age\",
      \"text\": \"oldest=0; for t in $(stat -c %W / 2>/dev/null) $(stat -c %Y /etc/machine-id 2>/dev/null) $(stat -c %Y /var/log/installer/syslog 2>/dev/null); do [ -n \\\"$t\\\" ] && [ \\\"$t\\\" -gt 0 ] && {{ [ \\\"$oldest\\\" -eq 0 ] || [ \\\"$t\\\" -lt \\\"$oldest\\\" ]; }} && oldest=$t; done; [ \\\"$oldest\\\" -gt 0 ] && echo \\\"$(( ($(date +%s) - oldest) / 86400 )) days\\\"\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"packages\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"shell\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"terminal\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"display\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"de\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"wm\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"cpu\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"gpu\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"command\",
      \"key\": \"NVIDIA Driver\",
      \"text\": \"cat /sys/module/nvidia/version 2>/dev/null || true\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"swap\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"memory\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"disk\",
      \"key\": \"Disk ({{?2}}{{2}}{{?}}{{/2}}Root{{/}})\",
      \"keyColor\": \"{key_color}\"
    }},
    {{
      \"type\": \"colors\"
    }}
  ]
}}
"
    )
}

/// Renders a universal stock-Debian Fastfetch `config.jsonc` using the official 256x256
/// `desktop-base` Debian swirl PNG via the Kitty graphics protocol with natural 1:1 proportions.
pub fn render_fastfetch_config() -> String {
    render_fastfetch_config_for_distro(DistroKind::Debian)
}

// ---------------------------------------------------------------------------
// Non-destructive user configuration deployment planner
// ---------------------------------------------------------------------------

/// Action planned for one user configuration file under `$XDG_CONFIG_HOME`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserConfigAction {
    /// Target file does not exist yet and may be created.
    Create,
    /// Target file carries a `debian-update` managed header and will be updated in place.
    UpdateManaged,
    /// Target file is already managed and identical to the rendered content.
    Unchanged,
    /// Target file is user-edited and explicit backup-and-replace consent was given.
    BackupAndReplace {
        /// Destination `.bak-YYYYMMDD-HHMMSS` path created before replacing the file.
        backup_path: PathBuf,
    },
    /// Target file is user-owned or unmanaged and must NOT be silently overwritten.
    SkipUserOwned {
        /// Suggested `.bak-YYYYMMDD-HHMMSS` path if the user later opts into backup-and-replace.
        backup_path: PathBuf,
    },
}

/// Planned operation for a single file inside a [`UserConfigDeployPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedUserConfigFile {
    /// Full destination path under the user's config root.
    pub target_path: PathBuf,
    /// Relative path from the config root.
    pub rel_path: String,
    /// Planned non-destructive action.
    pub action: UserConfigAction,
    /// Plain English explanation of why this action was chosen.
    pub reason: String,
    /// Rendered file content for preview or gated write by the caller.
    pub content: String,
}

/// Read-only, non-destructive deployment plan for user configuration files in `$HOME`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserConfigDeployPlan {
    /// User configuration root directory (for example `$XDG_CONFIG_HOME`).
    pub config_root: PathBuf,
    /// Validated `YYYYMMDD-HHMMSS` backup timestamp suffix.
    pub backup_stamp: String,
    /// Ordered per-file deployment actions.
    pub files: Vec<PlannedUserConfigFile>,
    /// True when at least one existing unmanaged or user-owned file was skipped.
    pub has_user_conflicts: bool,
    /// Short plain English summary of the plan.
    pub summary: String,
}

/// Returns true when `content` begins with a `debian-update` managed header line
/// (`# Managed by debian-update`, `-- Managed by debian-update`, or `// Managed by debian-update`).
pub fn is_managed_config_content(content: &str) -> bool {
    let first_line = content.lines().next().unwrap_or("");
    first_line.starts_with(MANAGED_HEADER)
        || first_line.starts_with(MANAGED_HEADER_LUA)
        || first_line.starts_with(MANAGED_HEADER_JSONC)
}

/// Validates a backup timestamp suffix in `YYYYMMDD-HHMMSS` format.
pub fn validate_backup_stamp(stamp: &str) -> Result<(), String> {
    let bytes = stamp.as_bytes();
    if bytes.len() != 15
        || bytes[8] != b'-'
        || !bytes[..8].iter().all(u8::is_ascii_digit)
        || !bytes[9..].iter().all(u8::is_ascii_digit)
    {
        return Err(format!(
            "Invalid backup timestamp '{stamp}'; expected YYYYMMDD-HHMMSS."
        ));
    }
    Ok(())
}

fn validate_safe_rel_path(rel_path: &str) -> Result<(), String> {
    if rel_path.is_empty() || rel_path.starts_with('/') {
        return Err(format!(
            "Invalid relative config path '{rel_path}'; must be non-empty and relative."
        ));
    }
    if rel_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "Invalid relative config path '{rel_path}'; control characters are not allowed."
        ));
    }
    let path = Path::new(rel_path);
    if path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(format!(
            "Invalid relative config path '{rel_path}'; path traversal is not allowed."
        ));
    }
    Ok(())
}

fn backup_path_for(target: &Path, stamp: &str) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(format!(".bak-{stamp}"));
    PathBuf::from(os)
}

/// Plans non-destructive deployment of user configuration files under `config_root`.
///
/// Strictly read-only: inspects existing files in `config_root` without mutating disk.
/// Safety rules enforced:
/// - Refuses to run when `running_as_root` is true (user configs in `$HOME` are never written as root).
/// - Never silently overwrites existing files that lack `# Managed by debian-update` or
///   `-- Managed by debian-update` on their first line.
/// - Never overwrites user-owned template files (`file.managed == false`) once they exist.
/// - Produces `.bak-YYYYMMDD-HHMMSS` backup paths for any user-edited conflict.
pub fn plan_user_config_deploy(
    config_root: &Path,
    files: &[RenderedConfigFile],
    backup_stamp: &str,
    allow_backup_replace: bool,
    running_as_root: bool,
) -> Result<UserConfigDeployPlan, String> {
    if running_as_root {
        return Err(
            "Refusing to plan or deploy user configuration in $HOME while running as root."
                .to_owned(),
        );
    }

    validate_backup_stamp(backup_stamp)?;

    let Some(root_str) = config_root.to_str() else {
        return Err("The user configuration root path must be valid UTF-8.".to_owned());
    };
    if root_str.is_empty() || root_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("The user configuration root path is invalid.".to_owned());
    }
    if config_root
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(
            "The user configuration root path must not contain parent-directory traversal ('..')."
                .to_owned(),
        );
    }

    let mut planned = Vec::with_capacity(files.len());
    let mut created = 0usize;
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    let mut backup_replaced = 0usize;
    let mut skipped = 0usize;

    for file in files {
        validate_safe_rel_path(&file.rel_path)?;
        let target_path = config_root.join(&file.rel_path);
        let backup_path = backup_path_for(&target_path, backup_stamp);

        let (action, reason) = match fs::symlink_metadata(&target_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                created += 1;
                (
                    UserConfigAction::Create,
                    "File does not exist yet; safe to create.".to_owned(),
                )
            }
            Err(err) => {
                skipped += 1;
                (
                    UserConfigAction::SkipUserOwned { backup_path },
                    format!(
                        "Could not inspect existing path ({err}); skipping to protect user data."
                    ),
                )
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                skipped += 1;
                (
                    UserConfigAction::SkipUserOwned { backup_path },
                    "Existing path is a symlink or non-regular file; refusing to overwrite."
                        .to_owned(),
                )
            }
            Ok(_) => {
                if !file.managed {
                    skipped += 1;
                    (
                        UserConfigAction::SkipUserOwned { backup_path },
                        "Existing user-owned configuration file is preserved untouched.".to_owned(),
                    )
                } else {
                    match fs::read_to_string(&target_path) {
                        Ok(existing) if is_managed_config_content(&existing) => {
                            if existing == file.content {
                                unchanged += 1;
                                (
                                    UserConfigAction::Unchanged,
                                    "Managed file already matches the rendered template."
                                        .to_owned(),
                                )
                            } else {
                                updated += 1;
                                (
                                    UserConfigAction::UpdateManaged,
                                    "Existing file carries the debian-update managed header; safe to update."
                                        .to_owned(),
                                )
                            }
                        }
                        Ok(_) => {
                            if allow_backup_replace {
                                backup_replaced += 1;
                                (
                                    UserConfigAction::BackupAndReplace { backup_path },
                                    "Existing user-edited file will be backed up before writing the managed template."
                                        .to_owned(),
                                )
                            } else {
                                skipped += 1;
                                (
                                    UserConfigAction::SkipUserOwned { backup_path },
                                    "Existing file lacks the debian-update managed header; refusing to overwrite silently."
                                        .to_owned(),
                                )
                            }
                        }
                        Err(err) => {
                            skipped += 1;
                            (
                                UserConfigAction::SkipUserOwned { backup_path },
                                format!(
                                    "Could not read existing file ({err}); skipping to protect user data."
                                ),
                            )
                        }
                    }
                }
            }
        };

        planned.push(PlannedUserConfigFile {
            target_path,
            rel_path: file.rel_path.clone(),
            action,
            reason,
            content: file.content.clone(),
        });
    }

    let has_user_conflicts = skipped > 0;
    let summary = format!(
        "User config plan: {created} create, {updated} update, {unchanged} unchanged, {backup_replaced} backup-and-replace, {skipped} skipped."
    );

    Ok(UserConfigDeployPlan {
        config_root: config_root.to_path_buf(),
        backup_stamp: backup_stamp.to_owned(),
        files: planned,
        has_user_conflicts,
        summary,
    })
}

// ---------------------------------------------------------------------------
// Wave 10: Noctalia v5 sandboxed mmdebstrap .deb builder (D52/D54),
// Norse Cursor Type 1 Hyprcursor + XCursor bundle support, and Mesa strategy
// evaluator (`docs/research/cachyos_kernel_nvidia_mesa_debian.md` §5).
// ---------------------------------------------------------------------------

/// Strict Footprint Guard allowlist for locally built Noctalia v5 `.deb` packages.
pub const NOCTALIA_FOOTPRINT_ALLOWLIST: &[&str] = &[
    "/usr/bin/noctalia",
    "/usr/libexec/noctalia/noctalia-pam-helper",
    "/usr/share/noctalia/**",
    "/usr/share/applications/dev.noctalia.Noctalia.desktop",
    "/usr/share/applications/dev.noctalia.Noctalia.Annotator.desktop",
    "/usr/share/icons/hicolor/scalable/apps/noctalia.svg",
];

/// Supported Debian architecture tokens for sandboxed local `.deb` build plans.
const SUPPORTED_DEBIAN_ARCHES: &[&str] = &[
    "amd64", "arm64", "armhf", "i386", "riscv64", "ppc64el", "s390x",
];

fn validate_debian_arch(arch: &str) -> Result<(), String> {
    if SUPPORTED_DEBIAN_ARCHES.contains(&arch) {
        Ok(())
    } else {
        Err(format!(
            "Unsupported Debian architecture '{arch}'; expected one of: {}.",
            SUPPORTED_DEBIAN_ARCHES.join(", ")
        ))
    }
}

/// Renders a native Debian `DEBIAN/control` template for a sandboxed Noctalia v5 `.deb` build.
///
/// Uses `${shlibs:Depends}` so `dpkg-shlibdeps` records real Debian shared-library dependencies
/// and protects the host against Debian sid/testing soname transitions.
pub fn render_noctalia_debian_control(version: &str, arch: &str) -> Result<String, String> {
    validate_noctalia_v5_version(version)?;
    validate_debian_arch(arch)?;

    Ok(format!(
        "\
Package: noctalia
Version: {version}-1~norse1
Section: x11
Priority: optional
Architecture: {arch}
Maintainer: debian-update local builder <root@localhost>
Depends: ${{shlibs:Depends}}
Homepage: {NOCTALIA_UPSTREAM_REPO}
Description: Wayland desktop shell for Hyprland (Noctalia v5)
 Native C++23 and Luau desktop shell for Hyprland and Wayland compositors,
 built in an isolated Debian mmdebstrap chroot with dpkg-shlibdeps.
"
    ))
}

/// Validates staged Noctalia v5 package file paths against the strict Footprint Guard allowlist.
///
/// Allows only `/usr/bin/noctalia`, `/usr/share/noctalia/**`, and
/// `/usr/share/applications/dev.noctalia.Noctalia.desktop`. Rejects any `/etc/` path,
/// path traversal, or unallowlisted file, and requires `/usr/bin/noctalia` to be present.
pub fn validate_noctalia_footprint_paths(paths: &[&str]) -> Result<(), String> {
    let mut has_binary = false;

    for &raw in paths {
        if raw.is_empty()
            || !raw.starts_with('/')
            || raw.contains("..")
            || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(format!(
                "Noctalia Footprint Guard rejected invalid package path '{raw}'."
            ));
        }

        if raw == "/etc" || raw.starts_with("/etc/") {
            return Err(format!(
                "Noctalia Footprint Guard rejected forbidden /etc/ path '{raw}'."
            ));
        }

        if raw == "/usr/bin/noctalia" {
            has_binary = true;
        } else if raw.starts_with("/usr/share/noctalia/")
            || raw == "/usr/share/applications/dev.noctalia.Noctalia.desktop"
        {
            // Explicitly permitted by the Noctalia Footprint Guard allowlist.
        } else {
            return Err(format!(
                "Noctalia Footprint Guard rejected unallowlisted path '{raw}'."
            ));
        }
    }

    if !has_binary {
        return Err(
            "Noctalia Footprint Guard requires /usr/bin/noctalia to be present in the package."
                .to_owned(),
        );
    }

    Ok(())
}

/// Complete sandboxed `mmdebstrap` chroot build plan for Noctalia v5 (D52/D54).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoctaliaChrootBuildPlan {
    /// Underlying Rank 3 build specification with pinned GitHub tag tarball and build dependencies.
    pub spec: NoctaliaBuildSpec,
    /// Target Debian architecture (for example `"amd64"`).
    pub arch: String,
    /// Target Debian suite for the isolated rootless `mmdebstrap` chroot (for example `"sid"`).
    pub suite: String,
    /// Rendered `DEBIAN/control` file template with `${shlibs:Depends}`.
    pub debian_control: String,
    /// Strict Footprint Guard allowlist patterns.
    pub footprint_allowlist: Vec<String>,
    /// Explicitly forbidden path prefixes enforced by Footprint Guard (always includes `"/etc/"`).
    pub forbidden_prefixes: Vec<String>,
    /// Ordered, read-only plan stages for the isolated `mmdebstrap` + `dpkg-deb` build.
    pub steps: Vec<String>,
    /// Post-build smoke-check command verifying the built binary.
    pub smoke_check: String,
    /// Snapshot of [`CURATED_INSTALL_OPEN`].
    pub gate_open: bool,
}

/// Builds a pure, read-only `mmdebstrap` chroot `.deb` build plan for Noctalia v5 (D52/D54).
///
/// Enforces pinned GitHub tag SHA-256 verification, C++23 Meson `-Dsystem_libraries=false`,
/// `dpkg-shlibdeps`, the strict Footprint Guard allowlist (zero `/etc/` files), and the
/// `noctalia --version` post-build smoke check.
pub fn render_noctalia_chroot_build_plan(
    version: &str,
    arch: &str,
    sha256_hex: &str,
    expected_bytes: Option<u64>,
) -> Result<NoctaliaChrootBuildPlan, String> {
    validate_debian_arch(arch)?;
    let mut spec = noctalia_v5_build_spec(version, sha256_hex, expected_bytes)?;
    spec.deb_filename = format!("noctalia_{version}-1~norse1_{arch}.deb");
    let debian_control = render_noctalia_debian_control(version, arch)?;

    let deps_csv = spec.build_deps.join(",");
    let meson_flags = spec.meson_flags.join(" ");
    let suite = "sid".to_owned();

    let steps = vec![
        format!(
            "Download pinned GitHub release tag tarball {} and verify SHA-256 {} (max {} bytes).",
            spec.source_pin.url, spec.source_pin.sha256_hex, spec.source_pin.max_bytes
        ),
        format!(
            "Create rootless isolated chroot: mmdebstrap --mode=unshare --variant=minbase --arch={arch} --include={deps_csv} {suite} <workdir>/chroot"
        ),
        format!(
            "Configure and build C++23/Luau source inside chroot: meson setup build {meson_flags} && ninja -C build"
        ),
        format!(
            "Install into staging root with DESTDIR and place Debian Open Use swirl at {NOCTALIA_DEBIAN_LOGO_PATH}."
        ),
        "Resolve native Debian shared-library Depends with dpkg-shlibdeps -O <stage>/usr/bin/noctalia."
            .to_owned(),
        format!(
            "Enforce Footprint Guard allowlist ({}) with zero /etc/ files, then run dpkg-deb --root-owner-group --build <stage> {}.",
            NOCTALIA_FOOTPRINT_ALLOWLIST.join(", "),
            spec.deb_filename
        ),
        "Run post-build smoke check inside the chroot: noctalia --version".to_owned(),
    ];

    Ok(NoctaliaChrootBuildPlan {
        spec,
        arch: arch.to_owned(),
        suite,
        debian_control,
        footprint_allowlist: NOCTALIA_FOOTPRINT_ALLOWLIST
            .iter()
            .map(|p| (*p).to_owned())
            .collect(),
        forbidden_prefixes: vec![
            "/etc/".to_owned(),
            "/boot/".to_owned(),
            "/usr/lib/modules/".to_owned(),
        ],
        steps,
        smoke_check: "noctalia --version".to_owned(),
        gate_open: CURATED_INSTALL_OPEN,
    })
}

// ---------------------------------------------------------------------------
// Norse Cursor Type 1 (Hyprcursor + XCursor bundle support)
// ---------------------------------------------------------------------------

/// Stable theme directory and environment identifier for Norse Cursor Type 1.
pub const NORSE_CURSOR_THEME_ID: &str = "Norse-Cursor-Type-1";

/// Human-readable display name for Norse Cursor Type 1.
pub const NORSE_CURSOR_DISPLAY_NAME: &str = "Norse Cursor Type 1";

/// Minimum supported cursor pixel size for Hyprland cursor environment drop-ins.
const CURSOR_MIN_SIZE: u16 = 12;

/// Maximum supported cursor pixel size for Hyprland cursor environment drop-ins.
const CURSOR_MAX_SIZE: u16 = 128;

/// Maximum directory recursion depth when validating a cursor bundle directory.
const CURSOR_BUNDLE_MAX_DEPTH: usize = 8;

/// Bloat and backup directory/file names forbidden inside a clean cursor theme bundle.
const CURSOR_FORBIDDEN_NAMES: &[&str] = &[
    "cursors_orig",
    "hyprcursors_orig",
    "backup",
    "backups",
    ".git",
    "__MACOSX",
    ".DS_Store",
];

/// Renders `manifest.hl` for the Norse Cursor Type 1 vector Hyprcursor theme.
pub fn render_cursor_manifest_hl() -> String {
    format!(
        "\
name = {NORSE_CURSOR_THEME_ID}
description = {NORSE_CURSOR_DISPLAY_NAME} Vector Hyprcursor Theme
version = 1.0
cursors_directory = hyprcursors
"
    )
}

/// Renders `index.theme` for the Norse Cursor Type 1 XCursor/Icon theme bundle.
pub fn render_cursor_index_theme() -> String {
    format!(
        "\
[Icon Theme]
Name={NORSE_CURSOR_DISPLAY_NAME}
Comment={NORSE_CURSOR_DISPLAY_NAME} Hyprcursor and XCursor Theme
"
    )
}

/// Validation summary returned by [`validate_cursor_bundle_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorBundleReport {
    /// Canonicalized root path of the validated cursor bundle directory.
    pub bundle_root: PathBuf,
    /// Number of `.hlc` compiled Hyprcursor files found under `hyprcursors/`.
    pub hyprcursor_count: usize,
    /// Number of XCursor entries found under `cursors/`.
    pub xcursor_count: usize,
}

fn is_forbidden_cursor_entry_name(name: &str) -> bool {
    if CURSOR_FORBIDDEN_NAMES.contains(&name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".orig")
        || lower.ends_with(".bak")
        || lower.ends_with(".tmp")
        || lower.contains("_orig")
        || lower.contains(".bak-")
}

fn validate_cursor_tree_entry(bundle_root: &Path, dir: &Path, depth: usize) -> Result<(), String> {
    if depth > CURSOR_BUNDLE_MAX_DEPTH {
        return Err("Cursor bundle directory exceeds maximum nesting depth.".to_owned());
    }

    let entries = fs::read_dir(dir).map_err(|err| {
        format!(
            "Failed to read cursor bundle directory '{}': {err}.",
            dir.display()
        )
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            format!(
                "Failed to inspect cursor bundle entry under '{}': {err}.",
                dir.display()
            )
        })?;
        let entry_path = entry.path();
        let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) else {
            return Err("Cursor bundle contains a non-UTF-8 filename.".to_owned());
        };

        if is_forbidden_cursor_entry_name(name) {
            return Err(format!(
                "Cursor bundle contains forbidden bloat or backup entry '{name}'."
            ));
        }

        let meta = fs::symlink_metadata(&entry_path).map_err(|err| {
            format!(
                "Failed to read metadata for cursor bundle entry '{}': {err}.",
                entry_path.display()
            )
        })?;

        if meta.file_type().is_symlink() {
            let resolved = fs::canonicalize(&entry_path).map_err(|err| {
                format!(
                    "Cursor bundle symlink '{}' is broken or unresolvable ({err}).",
                    entry_path.display()
                )
            })?;
            if !resolved.starts_with(bundle_root) {
                return Err(format!(
                    "Cursor bundle symlink '{}' escapes bundle root.",
                    entry_path.display()
                ));
            }
        } else if meta.is_dir() {
            validate_cursor_tree_entry(bundle_root, &entry_path, depth + 1)?;
        }
    }

    Ok(())
}

/// Validates a Hyprcursor + XCursor bundle directory without modifying disk.
///
/// Verifies:
/// - `manifest.hl` and `index.theme` exist as regular files inside the bundle root,
/// - `hyprcursors/` contains at least one `.hlc` file,
/// - `cursors/` contains at least one cursor entry,
/// - zero bloat/backup directories or files (such as `cursors_orig`, `*.bak`, `*.orig`), and
/// - every symlink inside the bundle resolves strictly within the canonical bundle root.
pub fn validate_cursor_bundle_dir(path: &Path) -> Result<CursorBundleReport, String> {
    let root_meta = fs::symlink_metadata(path).map_err(|err| {
        format!(
            "Cursor bundle directory '{}' could not be inspected ({err}).",
            path.display()
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(format!(
            "Cursor bundle path '{}' must be a regular directory.",
            path.display()
        ));
    }

    let bundle_root = fs::canonicalize(path).map_err(|err| {
        format!(
            "Cursor bundle directory '{}' could not be canonicalized ({err}).",
            path.display()
        )
    })?;

    // Recursively check for bloat/backup entries and escaping/broken symlinks.
    validate_cursor_tree_entry(&bundle_root, &bundle_root, 0)?;

    let manifest_path = bundle_root.join("manifest.hl");
    let manifest_meta = fs::symlink_metadata(&manifest_path)
        .map_err(|_| "Cursor bundle is missing required manifest.hl.".to_owned())?;
    if manifest_meta.file_type().is_symlink() || !manifest_meta.is_file() {
        return Err("Cursor bundle manifest.hl must be a regular file.".to_owned());
    }
    let manifest_content = fs::read_to_string(&manifest_path)
        .map_err(|err| format!("Failed to read cursor bundle manifest.hl ({err})."))?;
    if !manifest_content.contains("cursors_directory") {
        return Err("Cursor bundle manifest.hl must declare cursors_directory.".to_owned());
    }

    let index_path = bundle_root.join("index.theme");
    let index_meta = fs::symlink_metadata(&index_path)
        .map_err(|_| "Cursor bundle is missing required index.theme.".to_owned())?;
    if index_meta.file_type().is_symlink() || !index_meta.is_file() {
        return Err("Cursor bundle index.theme must be a regular file.".to_owned());
    }
    let index_content = fs::read_to_string(&index_path)
        .map_err(|err| format!("Failed to read cursor bundle index.theme ({err})."))?;
    if !index_content.contains("[Icon Theme]") {
        return Err("Cursor bundle index.theme must contain [Icon Theme].".to_owned());
    }

    let hyprcursors_dir = bundle_root.join("hyprcursors");
    let hypr_meta = fs::symlink_metadata(&hyprcursors_dir)
        .map_err(|_| "Cursor bundle is missing required hyprcursors/ directory.".to_owned())?;
    if hypr_meta.file_type().is_symlink() || !hypr_meta.is_dir() {
        return Err("Cursor bundle hyprcursors/ must be a regular directory.".to_owned());
    }

    let mut hyprcursor_count = 0usize;
    let hypr_entries = fs::read_dir(&hyprcursors_dir)
        .map_err(|err| format!("Failed to read hyprcursors/ directory ({err})."))?;
    for entry_res in hypr_entries {
        let entry =
            entry_res.map_err(|err| format!("Failed to inspect hyprcursors/ entry ({err})."))?;
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("hlc") {
            hyprcursor_count += 1;
        }
    }
    if hyprcursor_count == 0 {
        return Err(
            "Cursor bundle hyprcursors/ directory must contain at least one .hlc file.".to_owned(),
        );
    }

    let xcursors_dir = bundle_root.join("cursors");
    let xcur_meta = fs::symlink_metadata(&xcursors_dir)
        .map_err(|_| "Cursor bundle is missing required cursors/ directory.".to_owned())?;
    if xcur_meta.file_type().is_symlink() || !xcur_meta.is_dir() {
        return Err("Cursor bundle cursors/ must be a regular directory.".to_owned());
    }

    let mut xcursor_count = 0usize;
    let xcur_entries = fs::read_dir(&xcursors_dir)
        .map_err(|err| format!("Failed to read cursors/ directory ({err})."))?;
    for entry_res in xcur_entries {
        let entry =
            entry_res.map_err(|err| format!("Failed to inspect cursors/ entry ({err})."))?;
        let meta = fs::metadata(entry.path())
            .map_err(|err| format!("Failed to inspect cursors/ target ({err})."))?;
        if meta.is_file() {
            xcursor_count += 1;
        }
    }
    if xcursor_count == 0 {
        return Err(
            "Cursor bundle cursors/ directory must contain at least one XCursor file.".to_owned(),
        );
    }

    Ok(CursorBundleReport {
        bundle_root,
        hyprcursor_count,
        xcursor_count,
    })
}

/// Opt-in Hyprland cursor theme settings.
///
/// Defaults to `cursor_theme: None` so existing [`render_hyprland_templates`] output is never
/// altered unless the user explicitly opts into a cursor theme such as [`NORSE_CURSOR_THEME_ID`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandCursorOptions {
    /// Optional cursor theme identifier (for example `Some("Norse-Cursor-Type-1".to_owned())`).
    pub cursor_theme: Option<String>,
    /// XCursor pixel size (12..=128, defaults to 24).
    pub xcursor_size: u16,
    /// Hyprcursor pixel size (12..=128, defaults to 24).
    pub hyprcursor_size: u16,
}

impl Default for HyprlandCursorOptions {
    fn default() -> Self {
        Self {
            cursor_theme: None,
            xcursor_size: 24,
            hyprcursor_size: 24,
        }
    }
}

fn validate_cursor_theme_id(theme: &str) -> Result<(), String> {
    let trimmed = theme.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(
            "Cursor theme identifier must be between 1 and 64 ASCII characters.".to_owned(),
        );
    }
    if trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "Cursor theme identifier '{theme}' contains unsupported characters."
        ));
    }
    Ok(())
}

/// Renders an opt-in managed Hyprland cursor environment drop-in (`XCURSOR_*` + `HYPRCURSOR_*`).
///
/// Returns `Ok(None)` when `theme` is `None`. When `Some(theme)` is supplied, validates the
/// theme identifier and cursor sizes (`12..=128`) and emits `XCURSOR_THEME`, `XCURSOR_SIZE`,
/// `HYPRCURSOR_THEME`, `HYPRCURSOR_SIZE`, and `cursor { enable_hyprcursor = true }`.
pub fn render_hyprland_cursor_env(
    theme: Option<&str>,
    x_size: u16,
    hypr_size: u16,
) -> Result<Option<String>, String> {
    let Some(raw_theme) = theme else {
        return Ok(None);
    };
    validate_cursor_theme_id(raw_theme)?;

    if !(CURSOR_MIN_SIZE..=CURSOR_MAX_SIZE).contains(&x_size)
        || !(CURSOR_MIN_SIZE..=CURSOR_MAX_SIZE).contains(&hypr_size)
    {
        return Err(format!(
            "Cursor sizes must be between {CURSOR_MIN_SIZE} and {CURSOR_MAX_SIZE} pixels."
        ));
    }

    let clean_theme = raw_theme.trim();
    Ok(Some(format!(
        "\
{MANAGED_HEADER}
# Opt-in Hyprcursor and XCursor theme drop-in for Hyprland.
env = XCURSOR_THEME,{clean_theme}
env = XCURSOR_SIZE,{x_size}
env = HYPRCURSOR_THEME,{clean_theme}
env = HYPRCURSOR_SIZE,{hypr_size}

cursor {{
    enable_hyprcursor = true
}}
"
    )))
}

/// Renders [`render_hyprland_templates`] plus an optional managed cursor drop-in when opted in.
///
/// When `cursor.cursor_theme` is `None`, the returned file list is identical to
/// [`render_hyprland_templates`].
pub fn render_hyprland_templates_with_cursor(
    cfg: &HyprlandTemplateConfig,
    cursor: &HyprlandCursorOptions,
) -> Result<Vec<RenderedConfigFile>, String> {
    let mut files = render_hyprland_templates(cfg);
    if let Some(content) = render_hyprland_cursor_env(
        cursor.cursor_theme.as_deref(),
        cursor.xcursor_size,
        cursor.hyprcursor_size,
    )? {
        files.push(RenderedConfigFile {
            rel_path: "hypr/debian-update-cursor.conf".to_owned(),
            content,
            managed: true,
        });
    }
    Ok(files)
}

// ---------------------------------------------------------------------------
// Mesa strategy evaluator (`docs/research/cachyos_kernel_nvidia_mesa_debian.md` §5)
// ---------------------------------------------------------------------------

/// GPU vendor topology used to evaluate the safe Mesa packaging strategy on Debian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GpuVendor {
    /// AMD GPU using Mesa (`radeonsi` / `radv`).
    Amd,
    /// Intel GPU using Mesa (`iris` / `anv`).
    Intel,
    /// NVIDIA-only host (uses the NVIDIA driver stack rather than Mesa 3D/Vulkan).
    NvidiaOnly,
    /// Hybrid system with an AMD or Intel iGPU paired with a discrete NVIDIA GPU.
    HybridAmdOrIntelWithNvidia,
}

/// Enforced Mesa strategy on Debian testing/sid (§5 of the CachyOS study).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MesaStrategy {
    /// Default: use official Debian testing/sid native `mesa` (plus optional pinned `experimental`).
    UseDebianNative,
    /// Advanced opt-in (Phase P5+): build Mesa from Debian source inside an isolated `mmdebstrap`
    /// chroot with `dpkg-shlibdeps`, CachyOS `gamescope-fps-limiter.patch`, and
    /// `-D video-codecs=all` — offered only on AMD/Intel GPUs, never on NVIDIA-only hosts.
    OptionalLocalBuildOnlyForAmdIntel,
    /// Hard rejection: never repackage Arch or CachyOS binary `mesa` packages on Debian
    /// (`libLLVM.so.23` vs Debian `libllvm22` and `glibc 2.44` vs `libc6 2.43` ABI break).
    RefuseArchBinaryRepack,
}

impl MesaStrategy {
    /// Plain English label describing this Mesa strategy.
    pub const fn label(self) -> &'static str {
        match self {
            MesaStrategy::UseDebianNative => "Use Debian native Mesa",
            MesaStrategy::OptionalLocalBuildOnlyForAmdIntel => {
                "Optional local mmdebstrap Mesa build (AMD/Intel only)"
            }
            MesaStrategy::RefuseArchBinaryRepack => "Refuse Arch/CachyOS binary Mesa repackaging",
        }
    }

    /// Plain English technical rationale for this Mesa strategy.
    pub const fn rationale(self) -> &'static str {
        match self {
            MesaStrategy::UseDebianNative => {
                "Debian testing/sid native mesa matches host libllvm22, libc6, and XWayland with zero ABI risk; NVIDIA-only hosts gain nothing from custom Mesa builds."
            }
            MesaStrategy::OptionalLocalBuildOnlyForAmdIntel => {
                "Advanced AMD/Intel opt-in: compile Mesa from source in an isolated mmdebstrap chroot with dpkg-shlibdeps, gamescope-fps-limiter.patch, and -D video-codecs=all."
            }
            MesaStrategy::RefuseArchBinaryRepack => {
                "Arch/CachyOS binary Mesa links against libLLVM.so.23 and glibc 2.44, breaking Debian libllvm22, libc6 2.43, and XWayland."
            }
        }
    }

    /// Returns true only when an isolated local `mmdebstrap` Mesa build is permitted.
    pub const fn allows_local_mmdebstrap_build(self) -> bool {
        matches!(self, MesaStrategy::OptionalLocalBuildOnlyForAmdIntel)
    }
}

impl fmt::Display for MesaStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Evaluates the recommended Mesa strategy for `vendor` on Debian testing/sid (§5).
///
/// Rules enforced:
/// - Defaults to [`MesaStrategy::UseDebianNative`] on all hosts when no custom Gamescope build
///   is requested.
/// - Always returns [`MesaStrategy::UseDebianNative`] on [`GpuVendor::NvidiaOnly`] hosts,
///   hiding/discouraging local `mmdebstrap` Mesa builds where NVIDIA drives 3D/Vulkan.
/// - Permits [`MesaStrategy::OptionalLocalBuildOnlyForAmdIntel`] only when an AMD/Intel
///   (or hybrid) host explicitly opts into `want_custom_gamescope_build`.
pub const fn assess_mesa_strategy(
    vendor: GpuVendor,
    want_custom_gamescope_build: bool,
) -> MesaStrategy {
    match (vendor, want_custom_gamescope_build) {
        (GpuVendor::NvidiaOnly, _) => MesaStrategy::UseDebianNative,
        (GpuVendor::Amd | GpuVendor::Intel | GpuVendor::HybridAmdOrIntelWithNvidia, false) => {
            MesaStrategy::UseDebianNative
        }
        (GpuVendor::Amd | GpuVendor::Intel | GpuVendor::HybridAmdOrIntelWithNvidia, true) => {
            MesaStrategy::OptionalLocalBuildOnlyForAmdIntel
        }
    }
}

/// Evaluates Mesa source policy, unconditionally rejecting Arch/CachyOS binary Mesa repackaging.
pub const fn assess_mesa_source_policy(
    is_arch_or_cachyos_binary: bool,
    vendor: GpuVendor,
    want_custom_gamescope_build: bool,
) -> MesaStrategy {
    if is_arch_or_cachyos_binary {
        MesaStrategy::RefuseArchBinaryRepack
    } else {
        assess_mesa_strategy(vendor, want_custom_gamescope_build)
    }
}

// ---------------------------------------------------------------------------
// Wave 4: Distro-Aware Hyprland + Noctalia v5 Recipes, DaVinci Resolve t64
// Split, & RustGuard-Gated Non-Systemd SysVinit Renderers (lact, ananicy-cpp,
// scx) Modeled on 06_slacky-update-rs
// ---------------------------------------------------------------------------

/// Packages installed via `-t trixie-backports` on Debian 13 (Trixie), MX 25, LMDE 7, and Devuan 6.
///
/// Omits `gamescope` (which lives in Debian `contrib`, not `main`).
pub const HYPRLAND_TRIXIE_BACKPORTS_PACKAGES: &[&str] = &[
    "hyprland",
    "xdg-desktop-portal-hyprland",
    "hyprlock",
    "hypridle",
    "hyprpaper",
    "hyprpolkitagent",
];

/// Isolated `/opt/norse-apps/hyprland-noctalia` prefix used on Ubuntu 24.04 LTS (`noble`).
pub const HYPRLAND_NOBLE_OPT_BUNDLE_PREFIX: &str = "/opt/norse-apps/hyprland-noctalia";

/// Host `noble` `universe` session plumbing packages paired with the isolated
/// `/opt/norse-apps/hyprland-noctalia/` bundle on Ubuntu 24.04 LTS (omitting `desktop-base`,
/// `hyprland`, and `noctalia`, and leaving `/usr/lib/` untouched).
pub const HYPRLAND_NOBLE_HOST_PLUMBING_PACKAGES: &[&str] = &[
    "xwayland",
    "xdg-desktop-portal-gtk",
    "wl-clipboard",
    "grim",
    "slurp",
    "playerctl",
    "brightnessctl",
    "ddcutil",
    "wireplumber",
    "pipewire-pulse",
    "kitty",
    "fonts-inter",
    "fonts-jetbrains-mono",
];

/// Returns the Hyprland session package list tailored to `profile`.
///
/// Omits Debian-only `"desktop-base"` on Ubuntu-family distributions (`Ubuntu`, official
/// flavors, `LinuxMint`, `Zorin`, `PopOs`), and appends non-systemd plumbing (`seatd`,
/// `elogind`, `dbus-bin`) when `!profile.init.is_systemd()`.
#[must_use]
pub fn hyprland_session_packages_for_distro(profile: &DistroProfile) -> Vec<&'static str> {
    let omit_desktop_base = profile.kind.is_ubuntu_family() || profile.base.is_ubuntu_base();
    let mut pkgs: Vec<&'static str> = HYPRLAND_SESSION_PACKAGES
        .iter()
        .copied()
        .filter(|&pkg| !(omit_desktop_base && pkg == "desktop-base"))
        .collect();
    if !profile.init.is_systemd() {
        pkgs.extend_from_slice(HYPRLAND_NON_SYSTEMD_REQUIRED_PACKAGES);
    }
    pkgs
}

/// Required session plumbing packages on non-systemd Hyprland hosts (MX 25 SysVinit, Devuan 6):
/// `seatd` + `elogind` + `dbus-bin` (providing `dbus-run-session`).
pub const HYPRLAND_NON_SYSTEMD_REQUIRED_PACKAGES: &[&str] = &[
    "seatd",
    "elogind",
    "dbus-bin",
];

/// Packages explicitly omitted on non-systemd Hyprland hosts (require `systemd --user`).
pub const HYPRLAND_NON_SYSTEMD_FORBIDDEN_PACKAGES: &[&str] = &["uwsm"];

/// Canonical LSB SysVinit script path for LACT daemon.
pub const LACT_CANONICAL_INITD_PATH: &str = "/etc/init.d/lactd";
/// RustGuard `NonSystemdServiceScriptWrite`-allowlisted staged path for LACT daemon.
pub const LACT_STAGED_INITD_PATH: &str = "/etc/init.d/norse-lactd";
/// RustGuard-allowlisted default environment drop-in for LACT daemon.
pub const LACT_STAGED_DEFAULT_PATH: &str = "/etc/default/norse-lactd";

/// Canonical LSB SysVinit script path for Ananicy-Cpp daemon.
pub const ANANICY_CANONICAL_INITD_PATH: &str = "/etc/init.d/ananicy-cpp";
/// RustGuard `NonSystemdServiceScriptWrite`-allowlisted staged path for Ananicy-Cpp daemon.
pub const ANANICY_STAGED_INITD_PATH: &str = "/etc/init.d/norse-ananicy-cpp";
/// RustGuard-allowlisted default environment drop-in for Ananicy-Cpp daemon.
pub const ANANICY_STAGED_DEFAULT_PATH: &str = "/etc/default/norse-ananicy-cpp";

/// Canonical LSB SysVinit script path for `scx_loader` / `sched_ext` daemon.
pub const SCX_CANONICAL_INITD_PATH: &str = "/etc/init.d/scx-loader";
/// RustGuard `NonSystemdServiceScriptWrite`-allowlisted staged path for `scx_loader`.
pub const SCX_STAGED_INITD_PATH: &str = "/etc/init.d/norse-scx";
/// RustGuard-allowlisted default environment drop-in for `scx_loader`.
pub const SCX_STAGED_DEFAULT_PATH: &str = "/etc/default/norse-scx";
/// Canonical D-Bus system policy path read natively by non-systemd `dbus-daemon --system`
/// (never duplicated into `/etc/dbus-1/system.d/`).
pub const SCX_CANONICAL_DBUS_POLICY_PATH: &str = "/usr/share/dbus-1/system.d/org.scx.Loader.conf";
/// RustGuard `NonSystemdServiceScriptWrite`-allowlisted staged D-Bus policy drop-in.
pub const SCX_STAGED_DBUS_POLICY_PATH: &str = "/usr/share/dbus-1/system.d/norse-scx-loader.conf";
/// Conffile path for `scx_loader` scheduler selection.
pub const SCX_LOADER_CONFIG_PATH: &str = "/etc/scx_loader.toml";

/// Kernel option required for `sched_ext` BPF schedulers.
const SCHED_EXT_CONFIG_LINE: &str = "CONFIG_SCHED_CLASS_EXT=y";

/// Maximum bytes read from any single kernel config file during `sched_ext` probing (8 MiB).
const MAX_KERNEL_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

/// Classification tier for Hyprland + Noctalia v5 support across Debian/Ubuntu-family distros.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HyprlandRecipeTier {
    /// OOTB native packages in Debian Testing (`forky`) / Sid (`main`).
    OotbNative,
    /// Backports or repo recipe: Debian 13 / MX 25 (systemd) / LMDE 7 via `-t trixie-backports`
    /// + `noctalia-trixie.sources`, OR Ubuntu 26.04 LTS / 26.10 / Linux Mint 27 via `universe`
    /// + `noctalia-resolute.sources` / `noctalia-stonking.sources`.
    BackportsOrRepoRecipe,
    /// Isolated `/opt/norse-apps/hyprland-noctalia/` bundle (Ubuntu 24.04 LTS Noble):
    /// delivers compiled Hyprland + WirePlumber 0.5 + sdbus-c++ 2 + Noctalia v5 inside `/opt`
    /// alongside host `noble` `universe` plumbing without touching `/usr/lib/`.
    IsolatedOptBundle,
    /// Experimental non-systemd gate (MX 25 SysVinit, Devuan 6): requires `seatd` + `elogind`
    /// + `dbus-run-session`, omits `uwsm` and `systemd --user`.
    ExperimentalNonSystemd,
    /// Hard-blocked by RustGuard (Pop!_OS COSMIC, Bookworm/LMDE 6/Devuan 5, Ubuntu 22.04/25.x,
    /// FrankenMixed, or unrecognized distro).
    Blocked,
}

/// Complete, pure, `DistroProfile`-aware Hyprland + Noctalia v5 recipe plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandDistroRecipe {
    /// Target host distribution identity.
    pub distro: DistroKind,
    /// Target underlying Debian/Ubuntu base generation.
    pub base: DebianBase,
    /// Active PID 1 init system.
    pub init: InitKind,
    /// Classification tier for Hyprland + Noctalia v5 on this host.
    pub tier: HyprlandRecipeTier,
    /// Deterministic RustGuard Safety Shield verdict (`Allow`, `AllowWithNote`, `WarnGate`, `HardBlock`).
    pub verdict: ShieldVerdict,
    /// Optional APT target release passed via `-t <suite>` (e.g. `Some("trixie-backports")`).
    pub apt_target_release: Option<&'static str>,
    /// Required archive component (`Some("main")` or `Some("universe")`).
    pub required_archive_component: Option<&'static str>,
    /// Packages pinned to [`Self::apt_target_release`] when using backports (`hyprland`,
    /// `xdg-desktop-portal-hyprland`, `hyprlock`, `hypridle`, `hyprpaper`, `hyprpolkitagent`).
    pub backports_packages: Vec<&'static str>,
    /// Full session package list tailored to this distro and init system.
    pub session_packages: Vec<&'static str>,
    /// Packages explicitly excluded for this init system (e.g. `["uwsm"]` on SysVinit/OpenRC/runit).
    pub omitted_packages: Vec<&'static str>,
    /// Isolated `pkg.noctalia.dev` deb822 `.sources` drop-in spec when permitted.
    pub noctalia_apt_source: Option<NoctaliaAptRepoSpec>,
    /// True on non-systemd hosts requiring `seatd` + `elogind` + `dbus-run-session`.
    pub requires_seatd_elogind_dbus_run_session: bool,
    /// True on non-systemd hosts where `uwsm` and `systemd --user` must be omitted.
    pub omit_uwsm: bool,
    /// Minimum compatible Hyprland version for Noctalia v5 on this host (`"0.53.0"`, `"0.55.0"`, `"0.56.0"`, or `"0.57.0"`).
    pub min_hyprland_version: &'static str,
    /// Target Hyprland configuration syntax for this distro's shipped Hyprland version (`Lua` vs `Conf`).
    pub config_style: HyprConfigStyle,
    /// Isolated `/opt/norse-apps/hyprland-noctalia` prefix when `tier == HyprlandRecipeTier::IsolatedOptBundle`.
    pub opt_bundle_prefix: Option<&'static str>,
    /// Optional SysVinit-safe session wrapper script (`dbus-run-session`, no `uwsm`/`systemd --user`).
    pub session_launcher_script: Option<String>,
    /// Plain-English recipe notes and caveats for GUI/CLI display.
    pub notes: Vec<String>,
}

/// Renders a POSIX-safe non-systemd Hyprland session launcher modeled on
/// `06_slacky-update-rs/src/packages/curated_build/recipes/start_hyprland_session.sh`.
///
/// Uses `seatd` + `elogind` + `dbus-run-session` and deliberately omits `uwsm` and `systemctl --user`.
#[must_use]
pub fn render_hyprland_nonsystemd_session_launcher() -> String {
    format!(
        "\
#!/bin/sh
{MANAGED_HEADER}
# Non-systemd Hyprland session launcher (MX Linux 25 SysVinit / Devuan 6).
# Requires seatd + elogind + dbus-run-session; deliberately omits uwsm and systemd --user.
set -eu

export XDG_CURRENT_DESKTOP=Hyprland
export XDG_SESSION_TYPE=wayland
export XDG_SESSION_DESKTOP=Hyprland
export MOZ_ENABLE_WAYLAND=1
export QT_QPA_PLATFORM=\"wayland;xcb\"
export GDK_BACKEND=\"wayland,x11,*\"
export CLUTTER_BACKEND=wayland
export SDL_VIDEODRIVER=wayland

if [ -r /etc/hypr/hyprland.env ]; then
    . /etc/hypr/hyprland.env
fi
if [ -r \"${{XDG_CONFIG_HOME:-$HOME/.config}}/hypr/hyprland.env\" ]; then
    . \"${{XDG_CONFIG_HOME:-$HOME/.config}}/hypr/hyprland.env\"
fi

if [ -x /usr/bin/start-hyprland ]; then
    set -- /usr/bin/start-hyprland \"$@\"
else
    set -- /usr/bin/Hyprland \"$@\"
fi

if [ -z \"${{DBUS_SESSION_BUS_ADDRESS:-}}\" ] && command -v dbus-run-session >/dev/null 2>&1; then
    exec dbus-run-session \"$@\"
fi
exec \"$@\"
"
    )
}

/// Renders `hypr/modules/autostart.lua` adapted to the active [`InitKind`].
///
/// On non-systemd hosts (`SysVinit`, `OpenRc`, `Runit`), strips `--systemd` from
/// `dbus-update-activation-environment` and removes every `systemctl --user` invocation so
/// MX Linux 25 SysVinit and Devuan 6 start cleanly without systemd errors.
#[must_use]
pub fn render_hyprland_autostart_for_init(init: InitKind, use_hyprpaper: bool) -> String {
    let hyprpaper_line = if use_hyprpaper {
        "    hl.exec_cmd(\"sh -c 'command -v hyprpaper >/dev/null 2>&1 && hyprpaper'\")\n"
    } else {
        "    -- Wallpaper is managed by Noctalia; hyprpaper autostart disabled.\n"
    };

    if init.is_systemd() {
        format!(
            "\
{MANAGED_HEADER_LUA}
-- Clean session infrastructure autostart for systemd hosts.

hl.on(\"hyprland.start\", function()
    hl.exec_cmd(\"dbus-update-activation-environment --systemd WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE\")
    hl.exec_cmd(\"sh -c '[ -f \\\"$HOME/.Xresources\\\" ] && command -v xrdb >/dev/null 2>&1 && xrdb -merge \\\"$HOME/.Xresources\\\" || true'\")
    -- Noctalia v5 provides its own glass Polkit agent; only start external agents if Noctalia is absent.
    hl.exec_cmd(\"sh -c 'command -v noctalia >/dev/null 2>&1 || systemctl --user is-active -q hyprpolkitagent.service || {{ for p in /usr/libexec/hyprpolkitagent /usr/lib/x86_64-linux-gnu/libexec/hyprpolkitagent /usr/lib/x86_64-linux-gnu/libexec/polkit-kde-authentication-agent-1 /usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1; do [ -x \\\"$p\\\" ] && exec \\\"$p\\\"; done; }}'\")
    hl.exec_cmd(\"sh -c 'command -v hypridle >/dev/null 2>&1 && hypridle'\")
{hyprpaper_line}    hl.exec_cmd(\"sh -c 'command -v noctalia >/dev/null 2>&1 && noctalia'\")
    hl.exec_cmd(\"sh -c 'command -v wl-paste >/dev/null 2>&1 && command -v cliphist >/dev/null 2>&1 && wl-paste --type text --watch cliphist store'\")
    hl.exec_cmd(\"sh -c 'command -v debian-update-tray >/dev/null 2>&1 && ! pgrep -x debian-update-tray >/dev/null && debian-update-tray'\")
end)
"
        )
    } else {
        format!(
            "\
{MANAGED_HEADER_LUA}
-- Non-systemd Hyprland autostart (seatd + elogind + dbus-run-session).

hl.on(\"hyprland.start\", function()
    hl.exec_cmd(\"dbus-update-activation-environment WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE\")
    hl.exec_cmd(\"sh -c '[ -f \\\"$HOME/.Xresources\\\" ] && command -v xrdb >/dev/null 2>&1 && xrdb -merge \\\"$HOME/.Xresources\\\" || true'\")
    -- Noctalia v5 provides its own glass Polkit agent; start external agent directly when Noctalia is absent.
    hl.exec_cmd(\"sh -c 'command -v noctalia >/dev/null 2>&1 || pgrep -x hyprpolkitagent >/dev/null 2>&1 || {{ for p in /usr/libexec/hyprpolkitagent /usr/lib/x86_64-linux-gnu/libexec/hyprpolkitagent /usr/lib/x86_64-linux-gnu/libexec/polkit-kde-authentication-agent-1 /usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1; do [ -x \\\"$p\\\" ] && exec \\\"$p\\\"; done; }}'\")
    hl.exec_cmd(\"sh -c 'command -v hypridle >/dev/null 2>&1 && hypridle'\")
{hyprpaper_line}    hl.exec_cmd(\"sh -c 'command -v noctalia >/dev/null 2>&1 && noctalia'\")
    hl.exec_cmd(\"sh -c 'command -v wl-paste >/dev/null 2>&1 && command -v cliphist >/dev/null 2>&1 && wl-paste --type text --watch cliphist store'\")
    hl.exec_cmd(\"sh -c 'command -v debian-update-tray >/dev/null 2>&1 && ! pgrep -x debian-update-tray >/dev/null && debian-update-tray'\")
end)
"
        )
    }
}

fn blocked_hyprland_recipe(
    profile: &DistroProfile,
    block_code: &'static str,
    reason: String,
    recommended_alternative: Option<&'static str>,
) -> HyprlandDistroRecipe {
    HyprlandDistroRecipe {
        distro: profile.kind,
        base: profile.base,
        init: profile.init,
        tier: HyprlandRecipeTier::Blocked,
        verdict: ShieldVerdict::HardBlock {
            block_code,
            reason: reason.clone(),
            recommended_alternative,
        },
        apt_target_release: None,
        required_archive_component: None,
        backports_packages: Vec::new(),
        session_packages: Vec::new(),
        omitted_packages: Vec::new(),
        noctalia_apt_source: None,
        requires_seatd_elogind_dbus_run_session: false,
        omit_uwsm: false,
        min_hyprland_version: "0.57.0",
        config_style: HyprConfigStyle::Lua,
        opt_bundle_prefix: None,
        session_launcher_script: None,
        notes: vec![reason],
    }
}

/// Evaluates the complete, pure, `DistroProfile`-aware Hyprland + Noctalia v5 recipe plan.
///
/// Classification matrix:
/// * **Debian Testing (`forky`) / Sid (`unstable`):** OOTB `main` (Lua) + `noctalia-unstable.sources`.
/// * **Debian 13 (`trixie`), MX 25 (`systemd`), LMDE 7 (`Gigi`):** `-t trixie-backports`
///   (`hyprland`, `xdg-desktop-portal-hyprland`, `hyprlock`, `hypridle`, `hyprpaper`,
///   `hyprpolkitagent`, Lua) + `pkg.noctalia.dev` (`noctalia-trixie.sources`).
/// * **Ubuntu 26.04 LTS (`resolute`, all flavors) & Linux Mint 27 («Adrien»):** `universe`
///   (`hyprland 0.53.3+ds-4`, `.conf` syntax, `desktop-base` omitted) + `pkg.noctalia.dev`
///   (`noctalia-resolute.sources`).
/// * **Ubuntu 26.10 (`stonking`, all flavors):** `universe` (`hyprland 0.56.2+ds-1`, Lua syntax,
///   `desktop-base` omitted) + `pkg.noctalia.dev` (`noctalia-stonking.sources`).
/// * **Ubuntu 24.04 LTS (`noble`, excluding Pop!_OS):** `WarnGate` isolated `/opt/norse-apps/hyprland-noctalia/`
///   bundle + host `noble` `universe` plumbing without touching `/usr/lib/`.
/// * **MX 25 (`SysVinit`) & Devuan 6 (`Excalibur`):** Experimental gate (`WarnGate`) requiring
///   `seatd` + `elogind` + `dbus-run-session` and omitting `uwsm`, using `-t trixie-backports`
///   + `noctalia-trixie.sources`.
/// * **Pop!_OS 22.04/24.04/26.04 (COSMIC), any COSMIC desktop (`cosmic-greeter` /
///   `xdg-desktop-portal-cosmic`), LMDE 6, Devuan 5, Debian 12 Bookworm, Ubuntu 22.04/25.x,
///   FrankenMixed, and Unknown:** hard-blocked by RustGuard ("compile yourself" or upgrade / COSMIC lock).
#[must_use]
pub fn plan_hyprland_noctalia_recipe(
    profile: &DistroProfile,
    detected_desktops: &BTreeSet<DesktopKind>,
) -> HyprlandDistroRecipe {
    if profile.track.is_franken_mixed() {
        return blocked_hyprland_recipe(
            profile,
            "franken-mixed-sources",
            "Hyprland + Noctalia v5 installation is blocked while APT sources mix incompatible suites."
                .to_owned(),
            Some("Inspect Software Sources and remove foreign or mismatched suites."),
        );
    }

    if profile.kind == DistroKind::PopOs {
        return blocked_hyprland_recipe(
            profile,
            "popos-cosmic-hyprland-blocked",
            format!(
                "Pop!_OS ({}) is hard-blocked from Hyprland + Noctalia v5 due to cosmic-greeter session lifecycle conflicts, xdg-desktop-portal-cosmic D-Bus collisions, XDG_CURRENT_DESKTOP=COSMIC bleed, and unsupported base packaging.",
                profile.base.slug()
            ),
            Some("Keep native System76 COSMIC / GNOME desktop on Pop!_OS."),
        );
    }

    if detected_desktops.contains(&DesktopKind::Cosmic) {
        return blocked_hyprland_recipe(
            profile,
            "cosmic-desktop-portal-conflict",
            "COSMIC desktop detected (cosmic-greeter / xdg-desktop-portal-cosmic): Hyprland + Noctalia v5 is hard-blocked to prevent portal collisions and broken login sessions."
                .to_owned(),
            Some("Use COSMIC standalone or install Hyprland on a non-COSMIC host."),
        );
    }

    if profile.base.is_bookworm() {
        return blocked_hyprland_recipe(
            profile,
            "bookworm-hyprland-unsupported",
            format!(
                "{} (Debian 12 Bookworm pre-t64 ABI) lacks Hyprland backports, C++23 toolchain, and libwireplumber-0.5 required by Noctalia v5 (compile yourself or upgrade).",
                profile.kind.display_name()
            ),
            Some("Upgrade to Debian 13 (Trixie), LMDE 7, MX Linux 25, or Devuan 6."),
        );
    }

    if matches!(
        profile.base,
        DebianBase::UbuntuJammy2204 | DebianBase::UbuntuInterim25xx
    ) {
        return blocked_hyprland_recipe(
            profile,
            "ubuntu-base-hyprland-unsupported",
            format!(
                "{} ({}) is hard-blocked: Ubuntu 22.04 and 25.x interim releases lack supported Hyprland + Noctalia v5 packaging and third-party PPAs violate zero-FrankenDistro invariants (compile yourself or upgrade).",
                profile.kind.display_name(),
                profile.base.slug()
            ),
            Some("Upgrade to Ubuntu 24.04 LTS+, 26.04 LTS (Resolute), or 26.10 (Stonking)."),
        );
    }

    // Ubuntu 24.04 LTS (Noble, excluding Pop!_OS): isolated /opt/norse-apps/hyprland-noctalia/ bundle.
    if profile.base == DebianBase::UbuntuNoble2404
        && (profile.kind.is_ubuntu_official()
            || matches!(profile.kind, DistroKind::LinuxMint | DistroKind::Zorin))
    {
        let notes = vec![
            "Ubuntu 24.04 LTS (Noble): delivers compiled Hyprland + WirePlumber 0.5 + sdbus-c++ 2 + Noctalia v5 in an isolated /opt/norse-apps/hyprland-noctalia/ bundle without touching /usr/lib/."
                .to_owned(),
            "Installs only standard host noble universe session plumbing (xwayland, xdg-desktop-portal-gtk, wl-clipboard, grim, slurp, playerctl, brightnessctl, ddcutil, wireplumber, pipewire-pulse, kitty, fonts); omits Debian-only desktop-base."
                .to_owned(),
            "No pkg.noctalia.dev APT suite exists for noble; updates ship as norse-hyprland-noctalia isolated .deb bundles."
                .to_owned(),
        ];
        return HyprlandDistroRecipe {
            distro: profile.kind,
            base: profile.base,
            init: profile.init,
            tier: HyprlandRecipeTier::IsolatedOptBundle,
            verdict: ShieldVerdict::WarnGate {
                warn_code: "noble-isolated-opt-bundle",
                reason: format!(
                    "{} (24.04 Noble) delivers Hyprland + Noctalia v5 via isolated /opt/norse-apps/hyprland-noctalia/ bundle + host universe plumbing without modifying /usr/lib/.",
                    profile.kind.display_name()
                ),
                native_tool_hint: None,
            },
            apt_target_release: None,
            required_archive_component: Some("universe"),
            backports_packages: Vec::new(),
            session_packages: HYPRLAND_NOBLE_HOST_PLUMBING_PACKAGES.to_vec(),
            omitted_packages: vec!["desktop-base"],
            noctalia_apt_source: None,
            requires_seatd_elogind_dbus_run_session: false,
            omit_uwsm: false,
            min_hyprland_version: "0.57.0",
            config_style: HyprConfigStyle::Lua,
            opt_bundle_prefix: Some(HYPRLAND_NOBLE_OPT_BUNDLE_PREFIX),
            session_launcher_script: None,
            notes,
        };
    }

    let Ok(noctalia_source) = noctalia_apt_repo_for_distro(profile) else {
        return blocked_hyprland_recipe(
            profile,
            "hyprland-unsupported-distro",
            format!(
                "Hyprland + Noctalia v5 is not supported on {} ({}).",
                profile.kind.display_name(),
                profile.base.slug()
            ),
            None,
        );
    };

    // 1. Debian Testing (Forky) / Sid: OOTB native main (when systemd).
    if profile.kind == DistroKind::Debian
        && matches!(profile.base, DebianBase::Forky14 | DebianBase::Sid)
    {
        if profile.init.is_systemd() {
            return HyprlandDistroRecipe {
                distro: profile.kind,
                base: profile.base,
                init: profile.init,
                tier: HyprlandRecipeTier::OotbNative,
                verdict: ShieldVerdict::Allow,
                apt_target_release: None,
                required_archive_component: Some("main"),
                backports_packages: Vec::new(),
                session_packages: hyprland_session_packages_for_distro(profile),
                omitted_packages: Vec::new(),
                noctalia_apt_source: Some(noctalia_source),
                requires_seatd_elogind_dbus_run_session: false,
                omit_uwsm: false,
                min_hyprland_version: "0.57.0",
                config_style: HyprConfigStyle::Lua,
                opt_bundle_prefix: None,
                session_launcher_script: None,
                notes: vec![
                    "Debian Testing/Sid ships Hyprland 0.57+ natively in main with Lua-only configuration."
                        .to_owned(),
                    "Noctalia v5 is delivered via pkg.noctalia.dev (noctalia-unstable.sources) or isolated mmdebstrap chroot .deb."
                        .to_owned(),
                ],
            };
        }
        // Pure Debian Testing/Sid booted without systemd -> experimental non-systemd path.
        return HyprlandDistroRecipe {
            distro: profile.kind,
            base: profile.base,
            init: profile.init,
            tier: HyprlandRecipeTier::ExperimentalNonSystemd,
            verdict: ShieldVerdict::WarnGate {
                warn_code: "hyprland-nonsystemd-experimental",
                reason: "Non-systemd Hyprland session is experimental: requires seatd + elogind + dbus-run-session and omits uwsm."
                    .to_owned(),
                native_tool_hint: None,
            },
            apt_target_release: None,
            required_archive_component: Some("main"),
            backports_packages: Vec::new(),
            session_packages: hyprland_session_packages_for_distro(profile),
            omitted_packages: HYPRLAND_NON_SYSTEMD_FORBIDDEN_PACKAGES.to_vec(),
            noctalia_apt_source: Some(noctalia_source),
            requires_seatd_elogind_dbus_run_session: true,
            omit_uwsm: true,
            min_hyprland_version: "0.57.0",
            config_style: HyprConfigStyle::Lua,
            opt_bundle_prefix: None,
            session_launcher_script: Some(render_hyprland_nonsystemd_session_launcher()),
            notes: vec![
                "Non-systemd session: requires seatd + elogind + dbus-run-session; uwsm and systemctl --user are omitted."
                    .to_owned(),
            ],
        };
    }

    // 2. Debian 13 (Trixie), MX Linux 25, LMDE 7, Devuan 6 (all Trixie13 base).
    if matches!(
        profile.kind,
        DistroKind::Debian | DistroKind::MxLinux | DistroKind::Lmde | DistroKind::Devuan
    ) && profile.base == DebianBase::Trixie13
    {
        let mut notes = vec![
            "Installs Hyprland 0.55.x + portals via `-t trixie-backports` and Noctalia v5 via isolated /etc/apt/sources.list.d/noctalia-trixie.sources."
                .to_owned(),
        ];
        if profile.kind == DistroKind::Lmde {
            notes.push(
                "LMDE 7 already enables trixie-backports OOTB; never modifies official-package-repositories.list."
                    .to_owned(),
            );
        } else if profile.kind == DistroKind::MxLinux {
            notes.push(
                "Never edits mx.list or debian.list; keeps trixie-backports and noctalia-trixie.sources strictly isolated."
                    .to_owned(),
            );
        }

        if !profile.init.is_systemd() {
            notes.push(
                "Non-systemd experimental gate: requires seatd + elogind + dbus-run-session, strips systemctl --user from autostart.lua, and omits uwsm."
                    .to_owned(),
            );
            return HyprlandDistroRecipe {
                distro: profile.kind,
                base: profile.base,
                init: profile.init,
                tier: HyprlandRecipeTier::ExperimentalNonSystemd,
                verdict: ShieldVerdict::WarnGate {
                    warn_code: "hyprland-nonsystemd-experimental",
                    reason: format!(
                        "{} ({} init) requires the experimental non-systemd Hyprland recipe (seatd + elogind + dbus-run-session, no uwsm or systemd --user).",
                        profile.kind.display_name(),
                        profile.init.slug()
                    ),
                    native_tool_hint: if profile.kind == DistroKind::MxLinux {
                        Some("Booting MX Linux 25 with systemd enables the standard non-experimental Hyprland recipe.")
                    } else {
                        None
                    },
                },
                apt_target_release: Some("trixie-backports"),
                required_archive_component: Some("main"),
                backports_packages: HYPRLAND_TRIXIE_BACKPORTS_PACKAGES.to_vec(),
                session_packages: hyprland_session_packages_for_distro(profile),
                omitted_packages: HYPRLAND_NON_SYSTEMD_FORBIDDEN_PACKAGES.to_vec(),
                noctalia_apt_source: Some(noctalia_source),
                requires_seatd_elogind_dbus_run_session: true,
                omit_uwsm: true,
                min_hyprland_version: "0.55.0",
                config_style: HyprConfigStyle::Lua,
                opt_bundle_prefix: None,
                session_launcher_script: Some(render_hyprland_nonsystemd_session_launcher()),
                notes,
            };
        }

        return HyprlandDistroRecipe {
            distro: profile.kind,
            base: profile.base,
            init: profile.init,
            tier: HyprlandRecipeTier::BackportsOrRepoRecipe,
            verdict: ShieldVerdict::AllowWithNote {
                recipe_hint: Some("hyprland-trixie-backports"),
                note: format!(
                    "{} (Trixie): uses `-t trixie-backports` for Hyprland 0.55+ stack + pkg.noctalia.dev (noctalia-trixie.sources).",
                    profile.kind.display_name()
                ),
            },
            apt_target_release: Some("trixie-backports"),
            required_archive_component: Some("main"),
            backports_packages: HYPRLAND_TRIXIE_BACKPORTS_PACKAGES.to_vec(),
            session_packages: hyprland_session_packages_for_distro(profile),
            omitted_packages: Vec::new(),
            noctalia_apt_source: Some(noctalia_source),
            requires_seatd_elogind_dbus_run_session: false,
            omit_uwsm: false,
            min_hyprland_version: "0.55.0",
            config_style: HyprConfigStyle::Lua,
            opt_bundle_prefix: None,
            session_launcher_script: None,
            notes,
        };
    }

    // 3. Ubuntu 26.04 LTS (Resolute, all 10 official flavors) & Linux Mint 27 («Adrien»).
    if (profile.kind.is_ubuntu_official() || profile.kind == DistroKind::LinuxMint)
        && profile.base == DebianBase::UbuntuResolute2604
    {
        let mut notes = vec![
            "Installs Hyprland 0.53.3+ds-4 from Ubuntu Resolute universe (classic .conf syntax, pre-Lua) + Noctalia v5 via isolated /etc/apt/sources.list.d/noctalia-resolute.sources (desktop-base omitted)."
                .to_owned(),
        ];
        if profile.kind == DistroKind::LinuxMint {
            notes.push(
                "Linux Mint 27: never modifies official-package-repositories.list; adds Noctalia only via isolated noctalia-resolute.sources."
                    .to_owned(),
            );
        }
        return HyprlandDistroRecipe {
            distro: profile.kind,
            base: profile.base,
            init: profile.init,
            tier: HyprlandRecipeTier::BackportsOrRepoRecipe,
            verdict: ShieldVerdict::AllowWithNote {
                recipe_hint: Some("hyprland-ubuntu-resolute-universe"),
                note: format!(
                    "{} (Resolute 26.04): uses universe for Hyprland 0.53.3+ds-4 (.conf syntax) + pkg.noctalia.dev (noctalia-resolute.sources).",
                    profile.kind.display_name()
                ),
            },
            apt_target_release: None,
            required_archive_component: Some("universe"),
            backports_packages: Vec::new(),
            session_packages: hyprland_session_packages_for_distro(profile),
            omitted_packages: vec!["desktop-base"],
            noctalia_apt_source: Some(noctalia_source),
            requires_seatd_elogind_dbus_run_session: false,
            omit_uwsm: false,
            min_hyprland_version: "0.53.0",
            config_style: crate::noctalia_sync::hypr_config_style_for_version("0.53.3+ds-4"),
            opt_bundle_prefix: None,
            session_launcher_script: None,
            notes,
        };
    }

    // 4. Ubuntu 26.10 (Stonking, all official flavors) & Mint-on-Stonking.
    if (profile.kind.is_ubuntu_official() || profile.kind == DistroKind::LinuxMint)
        && profile.base == DebianBase::UbuntuStonking2610
    {
        let notes = vec![
            "Installs Hyprland 0.56.2+ds-1 (Lua) from Ubuntu Stonking universe + Noctalia v5 via isolated /etc/apt/sources.list.d/noctalia-stonking.sources or mmdebstrap fallback `stonking` (desktop-base omitted)."
                .to_owned(),
        ];
        return HyprlandDistroRecipe {
            distro: profile.kind,
            base: profile.base,
            init: profile.init,
            tier: HyprlandRecipeTier::BackportsOrRepoRecipe,
            verdict: ShieldVerdict::AllowWithNote {
                recipe_hint: Some("hyprland-ubuntu-stonking-universe"),
                note: format!(
                    "{} (Stonking 26.10): uses universe for Hyprland 0.56.2+ds-1 (Lua) + pkg.noctalia.dev (noctalia-stonking.sources).",
                    profile.kind.display_name()
                ),
            },
            apt_target_release: None,
            required_archive_component: Some("universe"),
            backports_packages: Vec::new(),
            session_packages: hyprland_session_packages_for_distro(profile),
            omitted_packages: vec!["desktop-base"],
            noctalia_apt_source: Some(noctalia_source),
            requires_seatd_elogind_dbus_run_session: false,
            omit_uwsm: false,
            min_hyprland_version: "0.56.0",
            config_style: crate::noctalia_sync::hypr_config_style_for_version("0.56.2+ds-1"),
            opt_bundle_prefix: None,
            session_launcher_script: None,
            notes,
        };
    }

    blocked_hyprland_recipe(
        profile,
        "hyprland-unsupported-distro",
        format!(
            "Hyprland + Noctalia v5 is blocked on {} ({}).",
            profile.kind.display_name(),
            profile.base.slug()
        ),
        None,
    )
}

/// Returns the host-matched `mmdebstrap` chroot suite for local Rank 3 `.deb` builds
/// (`noctalia`, `ananicy-cpp`, `scx`). Returns `None` for unsupported or unknown bases.
#[must_use]
pub const fn mmdebstrap_suite_for_distro(profile: &DistroProfile) -> Option<&'static str> {
    if profile.track.is_franken_mixed() {
        return None;
    }
    match profile.base {
        DebianBase::Sid => Some("sid"),
        DebianBase::Forky14 => Some("forky"),
        DebianBase::Trixie13 => Some("trixie"),
        DebianBase::UbuntuNoble2404 => Some("noble"),
        DebianBase::UbuntuResolute2604 => Some("resolute"),
        DebianBase::UbuntuStonking2610 => Some("stonking"),
        DebianBase::Bookworm12
        | DebianBase::UbuntuJammy2204
        | DebianBase::UbuntuInterim25xx
        | DebianBase::Unknown => None,
    }
}

/// Distro-aware `mmdebstrap` chroot build plan for Noctalia v5, parameterizing the chroot suite
/// (`trixie`, `forky`, `sid`, `resolute`, `stonking`) and enforcing RustGuard distro blocking.
pub fn render_noctalia_chroot_build_plan_for_distro(
    profile: &DistroProfile,
    version: &str,
    arch: &str,
    sha256_hex: &str,
    expected_bytes: Option<u64>,
) -> Result<NoctaliaChrootBuildPlan, String> {
    let repo_spec = noctalia_apt_repo_for_distro(profile).map_err(|e| e.to_string())?;
    let mut plan = render_noctalia_chroot_build_plan(version, arch, sha256_hex, expected_bytes)?;
    let suite = repo_spec.mmdebstrap_fallback_suite;
    if suite != plan.suite {
        let old_token = format!(" {} <workdir>/chroot", plan.suite);
        let new_token = if matches!(suite, "resolute" | "stonking") {
            format!(" --components=main,universe {suite} <workdir>/chroot")
        } else {
            format!(" {suite} <workdir>/chroot")
        };
        for step in &mut plan.steps {
            *step = step.replace(&old_token, &new_token);
        }
        plan.suite = suite.to_owned();
    }
    Ok(plan)
}

/// Distro-aware DaVinci Resolve setup planner splitting pre-`t64` (`Bookworm12`,
/// `UbuntuJammy2204`: `libapr1`, `libaprutil1`, `libasound2`) from `t64` (`Trixie13`+,
/// `UbuntuNoble2404`+: `libapr1t64`, `libaprutil1t64`, `libasound2t64`).
#[must_use]
pub fn plan_resolve_setup_for_distro(
    archive: &ResolveArchiveInfo,
    nvidia_present: bool,
    profile: &DistroProfile,
) -> ResolveSetupPlan {
    let mut plan = plan_resolve_setup(archive, nvidia_present);
    if matches!(
        profile.base,
        DebianBase::Bookworm12 | DebianBase::UbuntuJammy2204
    ) {
        for dep in &mut plan.apt_dependencies {
            match dep.as_str() {
                "libapr1t64" => *dep = "libapr1".to_owned(),
                "libaprutil1t64" => *dep = "libaprutil1".to_owned(),
                "libasound2t64" => *dep = "libasound2".to_owned(),
                _ => {}
            }
        }
        if let Some(step) = plan.steps.iter_mut().find(|s| s.id == "install-apt-deps") {
            step.commands = vec![format!(
                "apt-get install --no-install-recommends {}",
                plan.apt_dependencies.join(" ")
            )];
        }
    }
    plan
}

// ---------------------------------------------------------------------------
// Non-Systemd SysVinit Service Recipes (`lact`, `ananicy-cpp`, `scx`)
// Modeled on `/home/tux/SSD2/Coding/06_slacky-update-rs` and gated by RustGuard
// ---------------------------------------------------------------------------

/// Result of passively probing kernel `sched_ext` (`CONFIG_SCHED_CLASS_EXT=y`) support under
/// [`SysRoot`], modeled on `06_slacky-update-rs/src/packages/curated_build/guards.rs` and
/// extended for Debian/Ubuntu uncompressed `/boot/config-*` files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedExtProbe {
    /// True when `/sys/kernel/sched_ext` exists as a directory on the running kernel.
    pub sysfs_present: bool,
    /// Matching `/boot/config-*` filenames containing `CONFIG_SCHED_CLASS_EXT=y`.
    pub boot_config_matches: Vec<String>,
    /// Matching `/lib/modules/<kver>/{build/.config,config}` paths containing `CONFIG_SCHED_CLASS_EXT=y`.
    pub module_config_matches: Vec<String>,
    /// True when either the running kernel or any installed kernel config supports `sched_ext`.
    pub available: bool,
    /// Concise plain-English diagnostic summary.
    pub summary: String,
}

fn read_bounded_config_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_KERNEL_CONFIG_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn config_text_has_sched_ext(text: &str) -> bool {
    text.lines().any(|line| line.trim() == SCHED_EXT_CONFIG_LINE)
}

/// Passively probes `sched_ext` kernel availability under `root` without spawning commands.
///
/// Checks:
/// 1. `/sys/kernel/sched_ext` directory (live running kernel),
/// 2. `/boot/config-*` uncompressed Debian/Ubuntu kernel configs for `CONFIG_SCHED_CLASS_EXT=y`,
/// 3. `/lib/modules/<kver>/build/.config` and `/lib/modules/<kver>/config` for `CONFIG_SCHED_CLASS_EXT=y`.
#[must_use]
pub fn probe_sched_ext_support(root: &SysRoot) -> SchedExtProbe {
    let sysfs_present = root.path("/sys/kernel/sched_ext").is_dir();

    let mut boot_config_matches = Vec::new();
    let boot_dir = root.path("/boot");
    if let Ok(entries) = fs::read_dir(&boot_dir) {
        let mut boot_paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        boot_paths.sort();
        for path in boot_paths {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("config-") {
                continue;
            }
            if read_bounded_config_text(&path)
                .is_some_and(|text| config_text_has_sched_ext(&text))
            {
                boot_config_matches.push(format!("/boot/{name}"));
            }
        }
    }

    let mut module_config_matches = Vec::new();
    let modules_dir = root.path("/lib/modules");
    if let Ok(entries) = fs::read_dir(&modules_dir) {
        let mut kernel_dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        kernel_dirs.sort();
        for kdir in kernel_dirs {
            let Some(kname) = kdir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            for rel in ["build/.config", "config"] {
                let cfg_path = kdir.join(rel);
                if read_bounded_config_text(&cfg_path)
                    .is_some_and(|text| config_text_has_sched_ext(&text))
                {
                    module_config_matches.push(format!("/lib/modules/{kname}/{rel}"));
                }
            }
        }
    }

    let available =
        sysfs_present || !boot_config_matches.is_empty() || !module_config_matches.is_empty();
    let summary = if sysfs_present {
        "Running kernel exposes /sys/kernel/sched_ext; scx schedulers are supported.".to_owned()
    } else if available {
        format!(
            "Installed kernel config enables {SCHED_EXT_CONFIG_LINE} ({} boot, {} module match(es)); reboot into that kernel to activate scx.",
            boot_config_matches.len(),
            module_config_matches.len()
        )
    } else {
        "No installed kernel supports sched_ext (/sys/kernel/sched_ext and CONFIG_SCHED_CLASS_EXT=y absent).".to_owned()
    };

    SchedExtProbe {
        sysfs_present,
        boot_config_matches,
        module_config_matches,
        available,
        summary,
    }
}

/// Non-systemd daemon kind supported via LSB SysVinit recipes ported from `06_slacky-update-rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NonSystemdServiceKind {
    /// LACT GPU control daemon (`/usr/bin/lact daemon`, `/run/lactd.sock`).
    Lact,
    /// Ananicy-Cpp auto-nice daemon (`start --manual-scanning`, semaphore cleanup, `tracefs`).
    AnanicyCpp,
    /// `sched_ext` loader daemon (`scx_loader` + `debugfs` + `/usr/share/dbus-1/system.d/org.scx.Loader.conf`).
    ScxLoader,
}

/// Complete, pure, RustGuard-gated non-systemd SysVinit service recipe.
///
/// Every generated `initd_script` satisfies [`crate::shield::validate_script_payload`]
/// (`#!/bin/sh`, LSB header, `set -eu` within the first 25 lines, dual-init `/run/systemd/system`
/// exit guard) and can be staged atomically ONLY through
/// [`PermittedFs<NonSystemdServiceScriptWrite>`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonSystemdServiceRecipe {
    /// Service kind (`Lact`, `AnanicyCpp`, or `ScxLoader`).
    pub kind: NonSystemdServiceKind,
    /// Logical LSB service name (`"lactd"`, `"ananicy-cpp"`, or `"scx-loader"`).
    pub service_name: &'static str,
    /// Canonical upstream/packaging LSB init script path (`/etc/init.d/lactd`, `/etc/init.d/ananicy-cpp`, `/etc/init.d/scx-loader`).
    pub canonical_initd_path: &'static str,
    /// RustGuard `NonSystemdServiceScriptWrite`-allowlisted staged init script path (`/etc/init.d/norse-*`).
    pub staged_initd_path: &'static str,
    /// Rendered LSB SysVinit script content (passes `validate_script_payload`).
    pub initd_script: String,
    /// Optional RustGuard-allowlisted `/etc/default/norse-*` environment file path.
    pub staged_default_path: Option<&'static str>,
    /// Optional `/etc/default/norse-*` contents.
    pub default_env_content: Option<String>,
    /// Optional chroot-safe post-upgrade restart guard script (used by `lact`, modeled on `doinst_lact.sh`).
    pub upgrade_guard_script: Option<String>,
    /// Optional canonical D-Bus system policy path (`/usr/share/dbus-1/system.d/org.scx.Loader.conf` for `scx`, never `/etc/dbus-1/system.d/`).
    pub canonical_dbus_policy_path: Option<&'static str>,
    /// Optional RustGuard-allowlisted staged D-Bus policy path (`/usr/share/dbus-1/system.d/norse-scx-loader.conf`).
    pub staged_dbus_policy_path: Option<&'static str>,
    /// Optional D-Bus `<busconfig>` policy XML for `scx_loader`.
    pub dbus_policy_xml: Option<String>,
    /// Optional conffile path (`/etc/scx_loader.toml` for `scx`).
    pub loader_config_path: Option<&'static str>,
    /// Optional conffile contents (`/etc/scx_loader.toml`).
    pub loader_config_toml: Option<String>,
    /// Command to register the init script with SysVinit (`update-rc.d ... defaults`).
    pub update_rc_enable_cmd: &'static str,
    /// Plain-English operational notes.
    pub notes: Vec<String>,
}

/// Fail-closed RustGuard pre-flight check ensuring non-systemd SysVinit recipes are NEVER
/// rendered or staged on `InitKind::Systemd` hosts or unsupported distros.
fn require_non_systemd_service_green_light(profile: &DistroProfile) -> Result<(), ShieldRefusal> {
    match evaluate_shield::<NonSystemdServiceScriptWrite>(profile) {
        ShieldVerdict::Allow | ShieldVerdict::AllowWithNote { .. } => Ok(()),
        ShieldVerdict::WarnGate {
            warn_code, reason, ..
        } => Err(ShieldRefusal::WarnConsentRequired {
            permit_id: NonSystemdServiceScriptWrite::ID,
            warn_code,
            reason,
        }),
        ShieldVerdict::Hide { reason } => Err(ShieldRefusal::DistroBlocked {
            permit_id: NonSystemdServiceScriptWrite::ID,
            distro: profile.kind,
            init: profile.init,
            code: "hidden-on-distro",
            reason,
        }),
        ShieldVerdict::HardBlock {
            block_code, reason, ..
        } => Err(ShieldRefusal::DistroBlocked {
            permit_id: NonSystemdServiceScriptWrite::ID,
            distro: profile.kind,
            init: profile.init,
            code: block_code,
            reason,
        }),
    }
}

/// Renders the `/usr/share/dbus-1/system.d/org.scx.Loader.conf` D-Bus policy read natively by
/// non-systemd `dbus-daemon --system` (never duplicated into `/etc/dbus-1/system.d/`).
#[must_use]
pub fn render_scx_dbus_policy_xml() -> String {
    r#"<!DOCTYPE busconfig PUBLIC
 "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<!-- Managed by debian-update -->
<busconfig>
  <policy user="root">
    <allow own="org.scx.Loader"/>
    <allow send_destination="org.scx.Loader"/>
    <allow receive_sender="org.scx.Loader"/>
  </policy>
  <policy context="default">
    <allow send_destination="org.scx.Loader"
           send_interface="org.freedesktop.DBus.Introspectable"/>
    <allow send_destination="org.scx.Loader"
           send_interface="org.freedesktop.DBus.Properties"/>
    <allow send_destination="org.scx.Loader"
           send_interface="org.scx.Loader"/>
    <allow receive_sender="org.scx.Loader"/>
  </policy>
</busconfig>
"#
    .to_owned()
}

/// Renders the `/etc/scx_loader.toml` conffile template modeled on
/// `06_slacky-update-rs/src/packages/curated_build/recipes/scx_loader.toml`.
#[must_use]
pub fn render_scx_loader_toml() -> String {
    format!(
        "\
{MANAGED_HEADER}
# /etc/scx_loader.toml - Sched-EXT Loader Configuration (non-systemd compatible)
default_scheduler = \"scx_lavd\"

[schedulers.scx_lavd]
description = \"Latency-critical and gaming-oriented BPF scheduler\"
path = \"/usr/bin/scx_lavd\"
args = [\"--autopilot\"]

[schedulers.scx_bpfland]
description = \"BPFland gaming scheduler\"
path = \"/usr/bin/scx_bpfland\"

[schedulers.scx_rustland]
description = \"Rustland user-space gaming scheduler\"
path = \"/usr/bin/scx_rustland\"
"
    )
}

/// Renders the RustGuard-gated non-systemd SysVinit recipe for `lact` (`lactd`), modeled on
/// `06_slacky-update-rs/src/packages/curated_build/recipes/rc.lact` and `doinst_lact.sh`.
///
/// Hard-blocked on `InitKind::Systemd` hosts (returns `Err(ShieldRefusal::DistroBlocked)`).
pub fn render_lact_non_systemd_recipe(
    profile: &DistroProfile,
) -> Result<NonSystemdServiceRecipe, ShieldRefusal> {
    require_non_systemd_service_green_light(profile)?;

    let initd_script = r#"#!/bin/sh
### BEGIN INIT INFO
# Provides:          lactd norse-lactd
# Required-Start:    $local_fs $syslog
# Required-Stop:     $local_fs $syslog
# Should-Start:      udev
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: LACT GPU control daemon (non-systemd)
# Description:       Runs /usr/bin/lact daemon over /run/lactd.sock without systemd.
### END INIT INFO
# Managed by debian-update
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Dual-init guard: never run when booted under systemd PID 1 (e.g. MX Linux 25 systemd boot).
if [ -d /run/systemd/system ]; then
    exit 0
fi

BIN="/usr/bin/lact"
PIDFILE="/run/lactd.pid"
SOCKFILE="/run/lactd.sock"
LOGFILE="/var/log/lactd.log"

[ -r /etc/default/norse-lactd ] && . /etc/default/norse-lactd
[ -x "$BIN" ] || exit 0

lact_start() {
    if pgrep -f "/usr/bin/lact daemon" >/dev/null 2>&1; then
        echo "LACT daemon is already running."
        return 0
    fi
    rm -f "$SOCKFILE" "$PIDFILE"
    touch "$LOGFILE" && chmod 0640 "$LOGFILE"
    start-stop-daemon --start --quiet --oknodo --background \
        --make-pidfile --pidfile "$PIDFILE" \
        --startas /bin/sh -- -c "exec \"$BIN\" daemon >>\"$LOGFILE\" 2>&1"
}

lact_stop() {
    if [ -f "$PIDFILE" ]; then
        start-stop-daemon --stop --quiet --oknodo --retry=TERM/15/KILL/5 --pidfile "$PIDFILE" || true
        rm -f "$PIDFILE"
    fi
    pkill -TERM -f "/usr/bin/lact daemon" 2>/dev/null || true
    rm -f "$SOCKFILE"
}

lact_upgrade_restart() {
    # Chroot-safe upgrade restart guard (modeled on slacky-update-rs doinst_lact.sh):
    # restarts an already-running daemon so the upgraded binary takes over cleanly
    # and never leaves duplicate /usr/bin/lact daemon instances running.
    if [ "$(pwd -P)" != "/" ]; then
        return 0
    fi
    if pgrep -f "/usr/bin/lact daemon" >/dev/null 2>&1; then
        lact_stop
        sleep 1
        lact_start
    else
        lact_start
    fi
}

case "${1:-}" in
    start)
        lact_start
        ;;
    stop)
        lact_stop
        ;;
    restart|force-reload)
        lact_stop
        sleep 1
        lact_start
        ;;
    upgrade-restart)
        lact_upgrade_restart
        ;;
    status)
        if pgrep -f "/usr/bin/lact daemon" >/dev/null 2>&1; then
            echo "LACT daemon is running."
            "$BIN" cli profile get 2>/dev/null || true
            exit 0
        fi
        echo "LACT daemon is NOT running."
        exit 3
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|force-reload|upgrade-restart|status}" >&2
        exit 1
        ;;
esac
"#
    .to_owned();

    let upgrade_guard_script = r#"#!/bin/sh
# Managed by debian-update
# Chroot-safe LACT upgrade restart guard (modeled on slacky-update-rs doinst_lact.sh).
set -eu
if [ -d /run/systemd/system ]; then
    exit 0
fi
if [ "$(pwd -P)" = "/" ] && [ -x /usr/bin/lact ]; then
    INIT_SCRIPT=""
    if [ -x /etc/init.d/norse-lactd ]; then
        INIT_SCRIPT="/etc/init.d/norse-lactd"
    elif [ -x /etc/init.d/lactd ]; then
        INIT_SCRIPT="/etc/init.d/lactd"
    fi
    if [ -n "$INIT_SCRIPT" ]; then
        if pgrep -f "/usr/bin/lact daemon" >/dev/null 2>&1; then
            "$INIT_SCRIPT" restart >/dev/null 2>&1 || true
        else
            "$INIT_SCRIPT" start >/dev/null 2>&1 || true
        fi
    fi
fi
"#
    .to_owned();

    let default_env_content = format!(
        "\
{MANAGED_HEADER}
# Optional overrides for LACT non-systemd daemon (/etc/init.d/norse-lactd).
# Ensure /etc/lact/config.yaml sets admin_group: sudo (Debian/MX) or wheel (Devuan).
LOGFILE=\"/var/log/lactd.log\"
"
    );

    Ok(NonSystemdServiceRecipe {
        kind: NonSystemdServiceKind::Lact,
        service_name: "lactd",
        canonical_initd_path: LACT_CANONICAL_INITD_PATH,
        staged_initd_path: LACT_STAGED_INITD_PATH,
        initd_script,
        staged_default_path: Some(LACT_STAGED_DEFAULT_PATH),
        default_env_content: Some(default_env_content),
        upgrade_guard_script: Some(upgrade_guard_script),
        canonical_dbus_policy_path: None,
        staged_dbus_policy_path: None,
        dbus_policy_xml: None,
        loader_config_path: None,
        loader_config_toml: None,
        update_rc_enable_cmd: "update-rc.d norse-lactd defaults",
        notes: vec![
            "Runs /usr/bin/lact daemon directly over UNIX socket /run/lactd.sock with zero systemd dependency."
                .to_owned(),
            "Includes chroot-safe upgrade restart guard so upgrades restart cleanly without duplicate daemons."
                .to_owned(),
            "Dual-init guard exits 0 immediately if /run/systemd/system is present.".to_owned(),
        ],
    })
}

/// Renders the RustGuard-gated non-systemd SysVinit recipe for `ananicy-cpp`, modeled on
/// `06_slacky-update-rs/src/packages/curated_build/recipes/rc.ananicy-cpp`.
///
/// Includes `start --manual-scanning`, `--force-remove-semaphore`, stale `/dev/shm/sem.*ananicy*`
/// cleanup, `tracefs` mount check (`/sys/kernel/tracing`), and the dual-init systemd guard.
/// Hard-blocked on `InitKind::Systemd` hosts.
pub fn render_ananicy_non_systemd_recipe(
    profile: &DistroProfile,
) -> Result<NonSystemdServiceRecipe, ShieldRefusal> {
    require_non_systemd_service_green_light(profile)?;

    let initd_script = r#"#!/bin/sh
### BEGIN INIT INFO
# Provides:          ananicy-cpp norse-ananicy-cpp
# Required-Start:    $local_fs $syslog
# Required-Stop:     $local_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Ananicy-Cpp auto-nice daemon (non-systemd)
# Description:       Runs /usr/bin/ananicy-cpp start --manual-scanning with semaphore cleanup and tracefs check.
### END INIT INFO
# Managed by debian-update
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Dual-init guard: never run when booted under systemd PID 1 (e.g. MX Linux 25 systemd boot).
if [ -d /run/systemd/system ]; then
    exit 0
fi

BIN="/usr/bin/ananicy-cpp"
PIDFILE="/run/ananicy-cpp.pid"
LOGFILE="/var/log/ananicy-cpp.log"

[ -r /etc/default/norse-ananicy-cpp ] && . /etc/default/norse-ananicy-cpp
[ -x "$BIN" ] || exit 0

cleanup_semaphores() {
    "$BIN" --force-remove-semaphore 2>/dev/null || true
    rm -f "$PIDFILE" /var/run/ananicy-cpp.pid /dev/shm/sem.*ananicy* /dev/shm/*ananicy* 2>/dev/null || true
}

ensure_tracefs() {
    if [ -d /sys/kernel/tracing ] && ! mountpoint -q /sys/kernel/tracing 2>/dev/null; then
        mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
    fi
}

ananicy_start() {
    if ! pgrep -x ananicy-cpp >/dev/null 2>&1; then
        cleanup_semaphores
    else
        echo "Ananicy-Cpp daemon is already running."
        return 0
    fi
    ensure_tracefs
    touch "$LOGFILE" && chmod 0640 "$LOGFILE"
    start-stop-daemon --start --quiet --oknodo --background \
        --make-pidfile --pidfile "$PIDFILE" \
        --startas /bin/sh -- -c "exec \"$BIN\" start --manual-scanning >>\"$LOGFILE\" 2>&1"
}

ananicy_stop() {
    if [ -f "$PIDFILE" ]; then
        start-stop-daemon --stop --quiet --oknodo --retry=TERM/10/KILL/5 --pidfile "$PIDFILE" || true
    fi
    pkill -TERM -x ananicy-cpp 2>/dev/null || true
    sleep 1
    pkill -KILL -x ananicy-cpp 2>/dev/null || true
    cleanup_semaphores
}

case "${1:-}" in
    start)
        ananicy_start
        ;;
    stop)
        ananicy_stop
        ;;
    restart|force-reload)
        ananicy_stop
        sleep 1
        ananicy_start
        ;;
    status)
        if pgrep -x ananicy-cpp >/dev/null 2>&1; then
            echo "Ananicy-Cpp daemon is running."
            exit 0
        fi
        echo "Ananicy-Cpp daemon is NOT running."
        exit 3
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|force-reload|status}" >&2
        exit 1
        ;;
esac
"#
    .to_owned();

    let default_env_content = format!(
        "\
{MANAGED_HEADER}
# Optional overrides for Ananicy-Cpp non-systemd daemon (/etc/init.d/norse-ananicy-cpp).
LOGFILE=\"/var/log/ananicy-cpp.log\"
"
    );

    Ok(NonSystemdServiceRecipe {
        kind: NonSystemdServiceKind::AnanicyCpp,
        service_name: "ananicy-cpp",
        canonical_initd_path: ANANICY_CANONICAL_INITD_PATH,
        staged_initd_path: ANANICY_STAGED_INITD_PATH,
        initd_script,
        staged_default_path: Some(ANANICY_STAGED_DEFAULT_PATH),
        default_env_content: Some(default_env_content),
        upgrade_guard_script: None,
        canonical_dbus_policy_path: None,
        staged_dbus_policy_path: None,
        dbus_policy_xml: None,
        loader_config_path: None,
        loader_config_toml: None,
        update_rc_enable_cmd: "update-rc.d norse-ananicy-cpp defaults",
        notes: vec![
            "Starts /usr/bin/ananicy-cpp start --manual-scanning to avoid systemd-only cgroup slice hooks."
                .to_owned(),
            "Cleans stale POSIX semaphores (--force-remove-semaphore + /dev/shm/sem.*ananicy*) before start and after stop."
                .to_owned(),
            "Mounts tracefs on /sys/kernel/tracing when available and not yet mounted.".to_owned(),
        ],
    })
}

/// Renders the RustGuard-gated non-systemd SysVinit recipe for `scx` (`scx-loader`), modeled on
/// `06_slacky-update-rs/src/packages/curated_build/{guards.rs, recipes/rc.scx, recipes/scx_loader.toml}`.
///
/// Enforces:
/// 1. RustGuard [`NonSystemdServiceScriptWrite`] green light (hard-blocked on `InitKind::Systemd`),
/// 2. Passive `sched_ext` kernel availability check (`profile.kernel_has_sched_ext` OR
///    [`probe_sched_ext_support`] on `root` checking `/sys/kernel/sched_ext`, `/boot/config-*`,
///    and `/lib/modules/*/config`),
/// 3. `debugfs` mount check (`/sys/kernel/debug`),
/// 4. Single D-Bus system policy in `/usr/share/dbus-1/system.d/org.scx.Loader.conf` (never
///    duplicated into `/etc/dbus-1/system.d/`),
/// 5. LSB `/etc/init.d/scx-loader` (staged via `PermittedFs` at `/etc/init.d/norse-scx`) ordered
///    after `dbus`.
pub fn render_scx_non_systemd_recipe(
    profile: &DistroProfile,
    root: &SysRoot,
) -> Result<NonSystemdServiceRecipe, ShieldRefusal> {
    require_non_systemd_service_green_light(profile)?;

    let probe = probe_sched_ext_support(root);
    if !profile.kernel_has_sched_ext && !probe.available {
        return Err(ShieldRefusal::AbiOrHardwareIncompatible {
            permit_id: NonSystemdServiceScriptWrite::ID,
            detail: probe.summary,
        });
    }

    let initd_script = r#"#!/bin/sh
### BEGIN INIT INFO
# Provides:          scx-loader scx norse-scx
# Required-Start:    $local_fs $syslog dbus
# Required-Stop:     $local_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Sched-EXT BPF scheduler loader daemon (non-systemd)
# Description:       Verifies /sys/kernel/sched_ext, mounts debugfs, and runs scx_loader over system D-Bus.
### END INIT INFO
# Managed by debian-update
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Dual-init guard: never run when booted under systemd PID 1 (e.g. MX Linux 25 systemd boot).
if [ -d /run/systemd/system ]; then
    exit 0
fi

SCX_SCHED="${SCX_SCHED:-scx_lavd}"
LOADER_BIN="/usr/bin/scx_loader"
PIDFILE="/run/scx-loader.pid"
LOGFILE="/var/log/scx-loader.log"

[ -r /etc/default/norse-scx ] && . /etc/default/norse-scx

scx_check_support() {
    if [ ! -d /sys/kernel/sched_ext ]; then
        echo "Sched-EXT is not supported by the running kernel (/sys/kernel/sched_ext missing). Skipping."
        return 1
    fi
    if [ -d /sys/kernel/debug ] && ! mountpoint -q /sys/kernel/debug 2>/dev/null; then
        mount -t debugfs none /sys/kernel/debug 2>/dev/null || true
    fi
    return 0
}

scx_start() {
    if ! scx_check_support; then
        return 0
    fi
    touch "$LOGFILE" && chmod 0640 "$LOGFILE"
    if [ -x "$LOADER_BIN" ]; then
        if pgrep -x scx_loader >/dev/null 2>&1; then
            echo "scx_loader is already running."
            return 0
        fi
        start-stop-daemon --start --quiet --oknodo --background \
            --make-pidfile --pidfile "$PIDFILE" \
            --startas /bin/sh -- -c "exec \"$LOADER_BIN\" >>\"$LOGFILE\" 2>&1"
    elif command -v "$SCX_SCHED" >/dev/null 2>&1; then
        SCHED_BIN="$(command -v "$SCX_SCHED")"
        start-stop-daemon --start --quiet --oknodo --background \
            --make-pidfile --pidfile "$PIDFILE" \
            --startas /bin/sh -- -c "exec \"$SCHED_BIN\" --autopilot >>\"$LOGFILE\" 2>&1"
    else
        echo "Neither /usr/bin/scx_loader nor $SCX_SCHED is installed."
    fi
}

scx_stop() {
    if [ -f "$PIDFILE" ]; then
        start-stop-daemon --stop --quiet --oknodo --retry=TERM/10/KILL/5 --pidfile "$PIDFILE" || true
        rm -f "$PIDFILE"
    fi
    pkill -TERM -x scx_loader 2>/dev/null || true
    pkill -TERM -f "/usr/bin/scx_" 2>/dev/null || true
}

case "${1:-}" in
    start)
        scx_start
        ;;
    stop)
        scx_stop
        ;;
    restart|force-reload)
        scx_stop
        sleep 1
        scx_start
        ;;
    status)
        if [ ! -d /sys/kernel/sched_ext ]; then
            echo "Sched-EXT is not supported by the running kernel."
            exit 3
        fi
        if pgrep -x scx_loader >/dev/null 2>&1; then
            echo "scx_loader is running."
            exit 0
        fi
        if pgrep -f "/usr/bin/scx_" >/dev/null 2>&1; then
            echo "scx scheduler is running."
            exit 0
        fi
        echo "scx_loader is NOT running."
        exit 3
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|force-reload|status}" >&2
        exit 1
        ;;
esac
"#
    .to_owned();

    let default_env_content = format!(
        "\
{MANAGED_HEADER}
# Optional overrides for scx-loader non-systemd daemon (/etc/init.d/norse-scx).
SCX_SCHED=\"scx_lavd\"
LOGFILE=\"/var/log/scx-loader.log\"
"
    );

    Ok(NonSystemdServiceRecipe {
        kind: NonSystemdServiceKind::ScxLoader,
        service_name: "scx-loader",
        canonical_initd_path: SCX_CANONICAL_INITD_PATH,
        staged_initd_path: SCX_STAGED_INITD_PATH,
        initd_script,
        staged_default_path: Some(SCX_STAGED_DEFAULT_PATH),
        default_env_content: Some(default_env_content),
        upgrade_guard_script: None,
        canonical_dbus_policy_path: Some(SCX_CANONICAL_DBUS_POLICY_PATH),
        staged_dbus_policy_path: Some(SCX_STAGED_DBUS_POLICY_PATH),
        dbus_policy_xml: Some(render_scx_dbus_policy_xml()),
        loader_config_path: Some(SCX_LOADER_CONFIG_PATH),
        loader_config_toml: Some(render_scx_loader_toml()),
        update_rc_enable_cmd: "update-rc.d norse-scx defaults",
        notes: vec![
            probe.summary,
            "Mounts debugfs on /sys/kernel/debug when missing and starts scx_loader after system dbus."
                .to_owned(),
            "Ships D-Bus system policy only in /usr/share/dbus-1/system.d/ (never duplicated in /etc/dbus-1/system.d/)."
                .to_owned(),
        ],
    })
}

/// Atomically stages a [`NonSystemdServiceRecipe`] through a verified Stage 2
/// [`PermittedFs<NonSystemdServiceScriptWrite>`].
///
/// RustGuard compile-time and runtime guarantees:
/// * Impossible to obtain a `RustGuardPermit<NonSystemdServiceScriptWrite>` on `InitKind::Systemd`.
/// * Every executable init script passes `validate_script_payload` (`#!/bin/sh`, `set -eu` within
///   first 25 lines, zero CRLF/NUL) and `O_NOFOLLOW` atomic write (`0755`).
/// * Every staged path is checked against `NonSystemdServiceScriptWrite::allows_target_path`.
pub fn stage_non_systemd_service_recipe(
    fs: &PermittedFs<'_, NonSystemdServiceScriptWrite>,
    recipe: &NonSystemdServiceRecipe,
) -> Result<Vec<PathBuf>, ShieldRefusal> {
    let mut written = Vec::new();

    let initd = Path::new(recipe.staged_initd_path);
    fs.write_script_0755(initd, recipe.initd_script.as_bytes())?;
    written.push(initd.to_path_buf());

    if let (Some(default_path), Some(default_content)) = (
        recipe.staged_default_path,
        recipe.default_env_content.as_deref(),
    ) {
        let p = Path::new(default_path);
        fs.write_atomic_0644(p, default_content.as_bytes())?;
        written.push(p.to_path_buf());
    }

    if let (Some(dbus_path), Some(dbus_xml)) = (
        recipe.staged_dbus_policy_path,
        recipe.dbus_policy_xml.as_deref(),
    ) {
        let p = Path::new(dbus_path);
        fs.write_atomic_0644(p, dbus_xml.as_bytes())?;
        written.push(p.to_path_buf());
    }

    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn pkg(name: &str) -> Package {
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
    fn master_gate_is_open() {
        const { assert!(CURATED_INSTALL_OPEN) };
    }

    #[test]
    fn catalog_contains_all_required_apps_with_ordering_and_clean_copy() {
        let apps = catalog();
        let required_ids = [
            "mangohud",
            "goverlay",
            "gamemode",
            "gamescope",
            "steam",
            "hyprland",
            "hyprland-barebones",
            "faugus-launcher",
            "heroic",
            "lact",
            "lutris",
            "noctalia",
            "scx",
            "ananicy-cpp",
            "epic-games-launcher",
            "norse-vecpixel",
            "protonplus",
            "davinci-resolve",
        ];

        assert_eq!(
            apps.len(),
            required_ids.len(),
            "canonical catalog should match the exact approved roster"
        );
        for id in required_ids {
            assert!(
                find_app(id).is_some(),
                "expected curated catalog to contain '{id}'"
            );
        }
        for excluded_id in [
            "dmemcg-booster",
            "plasma-foreground-booster",
            "hyprland-focused-booster",
        ] {
            assert!(
                find_app(excluded_id).is_none(),
                "VRAM booster '{excluded_id}' must not appear in curated::catalog()"
            );
        }

        // Unique IDs and non-decreasing (rank, id) ordering.
        let mut seen = BTreeSet::new();
        for window in apps.windows(2) {
            let a = &window[0];
            let b = &window[1];
            assert!(
                (a.rank, a.id) < (b.rank, b.id),
                "catalog must be sorted by (rank, id): ({:?}, {}) vs ({:?}, {})",
                a.rank,
                a.id,
                b.rank,
                b.id
            );
        }

        for app in apps {
            assert!(seen.insert(app.id), "duplicate app id: {}", app.id);
            assert!(!app.name.trim().is_empty());
            assert!(!app.summary.trim().is_empty());
            assert!(!app.source_hint.trim().is_empty());
            assert!(!app.package_or_ref.trim().is_empty());
            assert!(!app.notes.trim().is_empty());
            assert!(
                app.summary.is_ascii() && app.notes.is_ascii() && app.name.is_ascii(),
                "catalog text for {} should be plain ASCII English",
                app.id
            );
            assert!(!app.notes.to_ascii_lowercase().contains("yast"));
        }

        // Verify key domain notes required by D50/D51/D59.
        let steam = find_app("steam").expect("steam");
        assert!(steam.notes.contains("i386"));
        assert!(steam.notes.contains("NVIDIA"));

        let noctalia = find_app("noctalia").expect("noctalia");
        assert_eq!(noctalia.rank, SourceRank::Rank3LocalChrootDeb);
        assert!(noctalia.notes.contains("v5"));

        let vecpixel = find_app("norse-vecpixel").expect("norse-vecpixel");
        assert_eq!(vecpixel.category, CuratedCategory::Creative);
        assert_eq!(vecpixel.rank, SourceRank::Rank4FlatpakOrAppImage);
        assert_eq!(
            vecpixel.package_or_ref,
            "no.norsesoftware.norsevecpixel.desktop"
        );
        assert!(vecpixel.notes.contains("NorseVecPixel"));
        assert!(vecpixel.notes.contains("SHA256SUMS"));

        // SourceRank ordering and metadata invariants.
        assert!(SourceRank::Rank1DebianRepo < SourceRank::Rank2SignedExtrepoOrVendorPin);
        assert!(SourceRank::Rank2SignedExtrepoOrVendorPin < SourceRank::Rank3LocalChrootDeb);
        assert!(SourceRank::Rank3LocalChrootDeb < SourceRank::Rank4FlatpakOrAppImage);
        for rank in [
            SourceRank::Rank1DebianRepo,
            SourceRank::Rank2SignedExtrepoOrVendorPin,
            SourceRank::Rank3LocalChrootDeb,
            SourceRank::Rank4FlatpakOrAppImage,
        ] {
            assert!(!rank.label().is_empty());
            assert!(!rank.trust_note().is_empty());
        }

        assert!(!catalog_by_category(CuratedCategory::Gaming).is_empty());
    }

    #[test]
    fn resolve_archive_validation_accepts_valid_free_and_studio() {
        let free_zip = validate_resolve_archive(Path::new(
            "/home/user/Downloads/DaVinci_Resolve_19.1.2_Linux.zip",
        ))
        .expect("valid free zip");
        assert_eq!(
            free_zip,
            ResolveArchiveInfo {
                edition: ResolveEdition::Free,
                version: "19.1.2".to_owned(),
                extension: "zip".to_owned(),
            }
        );

        let studio_zip =
            validate_resolve_archive(Path::new("DaVinci_Resolve_Studio_19.1.2_Linux.zip"))
                .expect("valid studio zip");
        assert_eq!(
            studio_zip,
            ResolveArchiveInfo {
                edition: ResolveEdition::Studio,
                version: "19.1.2".to_owned(),
                extension: "zip".to_owned(),
            }
        );

        let studio_run =
            validate_resolve_archive(Path::new("DaVinci_Resolve_Studio_21.0_Linux.run"))
                .expect("valid studio run");
        assert_eq!(studio_run.edition, ResolveEdition::Studio);
        assert_eq!(studio_run.version, "21.0");
        assert_eq!(studio_run.extension, "run");
    }

    #[test]
    fn resolve_archive_validation_rejects_traversal_control_chars_and_bad_names() {
        let bad_cases = [
            "",
            "../DaVinci_Resolve_19.1.2_Linux.zip",
            "/tmp/../DaVinci_Resolve_19.1.2_Linux.zip",
            "DaVinci_Resolve_19.1.2_Linux.zip\0.txt",
            "DaVinci_Resolve_19.1.2_Linux.zip\n",
            "Resolve_19.1.2_Linux.zip",
            "DaVinci_Resolve_19.1.2_Windows.zip",
            "DaVinci_Resolve_19.1.2_Linux.tar.gz",
            "DaVinci_Resolve_12.5_Linux.zip",
            "DaVinci_Resolve_99.0_Linux.zip",
            "DaVinci_Resolve_abc_Linux.zip",
            "DaVinci_Resolve_19_Linux.zip",
        ];

        for bad in bad_cases {
            let err = validate_resolve_archive(Path::new(bad))
                .expect_err(&format!("expected rejection for {bad:?}"));
            assert!(!err.trim().is_empty());
            assert!(
                err.ends_with('.'),
                "error should be a clear sentence: {err}"
            );
        }
    }

    #[test]
    fn resolve_setup_plan_isolates_glib_and_never_uses_world_writable_modes() {
        let studio = validate_resolve_archive(Path::new("DaVinci_Resolve_Studio_19.1.2_Linux.zip"))
            .expect("studio");
        let plan = plan_resolve_setup(&studio, true);

        assert!(plan.gate_open);
        assert_eq!(plan.group_name, "resolve");
        assert_eq!(plan.dir_mode, "0750");
        assert_eq!(plan.file_mode, "0640");
        assert_eq!(plan.disabled_libs_dir, "/opt/resolve/libs/disabled");
        assert!(
            plan.disabled_lib_patterns
                .iter()
                .any(|p| p.contains("libglib-2.0.so*"))
        );
        assert!(
            plan.disabled_lib_patterns
                .iter()
                .any(|p| p.contains("libgio-2.0.so*"))
        );
        assert!(
            plan.disabled_lib_patterns
                .iter()
                .any(|p| p.contains("libgmodule-2.0.so*"))
        );
        assert!(
            plan.disabled_lib_patterns
                .iter()
                .any(|p| p.contains("libgobject-2.0.so*"))
        );

        let glib_step = plan
            .steps
            .iter()
            .find(|s| s.id == "isolate-bundled-glib")
            .expect("glib step");
        assert!(glib_step.reversible);
        assert!(
            glib_step
                .commands
                .iter()
                .any(|c| c.contains("/opt/resolve/libs/disabled/"))
        );

        assert!(plan.audio_note.contains("dvcp-aac"));
        assert!(
            plan.wayland_nvidia_notes
                .iter()
                .any(|n| n.contains("LIBVA_DRIVER_NAME=nvidia"))
        );

        // Verify zero "777" modes anywhere in the plan.
        let serialized = format!("{plan:?}");
        assert!(
            !serialized.contains("777"),
            "Resolve plan must never use 777 permissions: {serialized}"
        );

        // Free edition without NVIDIA includes ffmpeg PCM note and no NVIDIA vars.
        let free =
            validate_resolve_archive(Path::new("DaVinci_Resolve_19.1.2_Linux.run")).expect("free");
        let free_plan = plan_resolve_setup(&free, false);
        assert!(free_plan.audio_note.contains("ffmpeg"));
        assert!(
            !free_plan
                .wayland_nvidia_notes
                .iter()
                .any(|n| n.contains("LIBVA_DRIVER_NAME=nvidia"))
        );
    }

    #[test]
    fn hyprland_readiness_full_setup_and_nvidia_env() {
        let installed = vec![
            pkg("hyprland"),
            pkg("hyprlock"),
            pkg("xdg-desktop-portal-hyprland"),
            pkg("kitty"),
            pkg("hyprpolkitagent"),
        ];

        let assessment = assess_hyprland_readiness(&installed, true);
        assert!(assessment.ready, "missing: {:?}", assessment.missing);
        assert!(assessment.missing.is_empty());
        assert!(assessment.critical_guard_warnings.is_empty());
        assert!(
            assessment
                .protected_packages
                .contains(&"hyprland".to_owned())
        );
        assert!(
            assessment
                .protected_packages
                .contains(&"hyprlock".to_owned())
        );
        assert!(assessment.protected_packages.contains(&"kitty".to_owned()));
        assert!(assessment.nvidia_env_recommended);

        let dropin = assessment.nvidia_env_dropin.expect("nvidia dropin");
        assert!(dropin.starts_with("# Managed by debian-update\n"));
        assert!(!dropin.contains("GBM_BACKEND"));
        assert!(dropin.contains("__GLX_VENDOR_LIBRARY_NAME=nvidia"));
        assert!(dropin.contains("NVD_BACKEND=direct"));
        assert!(dropin.contains("LIBVA_DRIVER_NAME=nvidia"));
    }

    #[test]
    fn hyprland_readiness_flags_missing_lockscreen_and_missing_last_terminal() {
        // hyprlock has only leftover config (rc), no terminal installed.
        let installed = vec![
            pkg("hyprland"),
            removed_pkg("hyprlock"),
            pkg("xdg-desktop-portal-hyprland"),
            pkg("polkit-kde-agent-1"),
        ];

        let assessment = assess_hyprland_readiness(&installed, false);
        assert!(!assessment.ready);
        assert!(!assessment.nvidia_env_recommended);
        assert!(assessment.nvidia_env_dropin.is_none());
        assert!(
            assessment
                .critical_guard_warnings
                .iter()
                .any(|w| w.contains("hyprlock"))
        );
        assert!(
            assessment
                .critical_guard_warnings
                .iter()
                .any(|w| w.contains("lifeline terminal"))
        );
    }

    #[test]
    fn hyprland_critical_guard_blocks_removing_compositor_lockscreen_or_last_terminal() {
        let single_term = vec![pkg("hyprland"), pkg("hyprlock"), pkg("foot")];
        let warnings = check_hyprland_critical_guard(&single_term, &["foot"]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("last lifeline terminal"));

        let two_terms = vec![pkg("hyprland"), pkg("hyprlock"), pkg("foot"), pkg("kitty")];
        assert!(check_hyprland_critical_guard(&two_terms, &["foot"]).is_empty());

        let both_removed = check_hyprland_critical_guard(&two_terms, &["foot", "kitty"]);
        assert_eq!(both_removed.len(), 1);
        assert!(both_removed[0].contains("last lifeline terminal"));

        let core_removed = check_hyprland_critical_guard(&two_terms, &["hyprland", "hyprlock"]);
        assert_eq!(core_removed.len(), 2);
        assert!(core_removed.iter().any(|w| w.contains("hyprland")));
        assert!(core_removed.iter().any(|w| w.contains("hyprlock")));
    }

    #[test]
    fn render_nvidia_wayland_env_starts_with_managed_header() {
        let rendered = render_nvidia_wayland_env();
        assert!(rendered.starts_with(MANAGED_HEADER));
        assert!(!rendered.contains("GBM_BACKEND"));
        assert!(rendered.contains("__GLX_VENDOR_LIBRARY_NAME=nvidia"));
        assert!(rendered.contains("NVD_BACKEND=direct"));
    }

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path =
                std::env::temp_dir().join(format!("debian-update-curated-{label}-{pid}-{seq}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn hyprland_session_packages_and_noctalia_v5_pin_and_build_deps() {
        for expected in [
            "hyprland",
            "hyprlock",
            "hypridle",
            "hyprpaper",
            "hyprpolkitagent",
            "xdg-desktop-portal-hyprland",
            "xdg-desktop-portal-gtk",
            "xwayland",
            "nwg-displays",
            "fonts-inter",
            "kitty",
        ] {
            assert!(
                HYPRLAND_SESSION_PACKAGES.contains(&expected),
                "missing session package {expected}"
            );
        }

        // If foot is already installed, kitty is omitted from install list.
        let installed = vec![pkg("hyprland"), pkg("foot"), pkg("fonts-inter")];
        let needed = hyprland_session_install_packages(&installed);
        assert!(!needed.contains(&"hyprland"));
        assert!(!needed.contains(&"fonts-inter"));
        assert!(!needed.contains(&"kitty"));
        assert!(needed.contains(&"hyprlock"));
        assert!(needed.contains(&"xwayland"));
        assert!(needed.contains(&"nwg-displays"));

        // Verify key Meson/C++23 Debian sid build dependencies for Noctalia v5.
        for dep in [
            "meson",
            "ninja-build",
            "g++",
            "mmdebstrap",
            "dpkg-dev",
            "libwayland-dev",
            "libtomlplusplus-dev",
            "libsdbus-c++-dev",
            "libpipewire-0.3-dev",
            "libwireplumber-0.5-dev",
            "libical-dev",
            "libjxl-dev",
            "libstb-dev",
        ] {
            assert!(
                NOCTALIA_BUILD_DEPS.contains(&dep),
                "missing Noctalia build dep {dep}"
            );
        }

        let valid_sha = "a".repeat(64);
        let spec = noctalia_v5_build_spec("5.3.0", &valid_sha, Some(4_194_304))
            .expect("valid Noctalia v5 spec");
        assert_eq!(spec.source_pin.package, "noctalia");
        assert_eq!(
            spec.source_pin.url,
            "https://github.com/noctalia-dev/noctalia/archive/refs/tags/v5.3.0.tar.gz"
        );
        assert_eq!(spec.deb_filename, "noctalia_5.3.0-1~norse1_amd64.deb");
        assert!(spec.meson_flags.contains(&"-Dsystem_libraries=false"));
        assert!(
            spec.footprint_allowed_prefixes
                .contains(&"/usr/bin/noctalia".to_owned())
        );

        // Rejects v4, floating branches, invalid SHA-256, and oversized archives.
        assert!(noctalia_v5_source_pin("4.9.0", &valid_sha, None).is_err());
        assert!(noctalia_v5_source_pin("main", &valid_sha, None).is_err());
        assert!(noctalia_v5_source_pin("5.3.0", "not-a-sha", None).is_err());
        assert!(
            noctalia_v5_source_pin("5.3.0", &valid_sha, Some(NOCTALIA_MAX_SOURCE_BYTES + 1))
                .is_err()
        );
    }

    #[test]
    fn hyprland_session_readiness_checks_packages_modeset_and_wayland_desktop() {
        let tmp = TempDirGuard::new("session-readiness");
        let root = SysRoot::at(tmp.path());

        let modeset_path = root.path(NVIDIA_DRM_MODESET_PARAM);
        fs::create_dir_all(modeset_path.parent().expect("modeset parent")).expect("mkdir modeset");
        fs::write(&modeset_path, "Y\n").expect("write modeset Y");

        let desktop_path = root.path(HYPRLAND_WAYLAND_SESSION_DESKTOP);
        fs::create_dir_all(desktop_path.parent().expect("desktop parent")).expect("mkdir desktop");
        fs::write(&desktop_path, "[Desktop Entry]\nName=Hyprland\n").expect("write desktop");

        let full_installed = vec![
            pkg("hyprland"),
            pkg("hyprlock"),
            pkg("hypridle"),
            pkg("xdg-desktop-portal-hyprland"),
            pkg("kitty"),
            pkg("hyprpolkitagent"),
            pkg("noctalia"),
            pkg("xwayland"),
            pkg("nvidia-vaapi-driver"),
        ];

        let ready = assess_hyprland_session_readiness(&full_installed, &root, true);
        assert!(
            ready.session_ready,
            "missing: {:?}, warnings: {:?}",
            ready.missing, ready.warnings
        );
        assert!(ready.noctalia_present);
        assert!(ready.hypridle_present);
        assert!(ready.xwayland_present);
        assert!(ready.nvidia_vaapi_driver_present);
        assert_eq!(ready.nvidia_drm_modeset_enabled, Some(true));
        assert!(ready.wayland_session_desktop_present);
        assert!(ready.stale_uwsm_session_warning.is_none());
        assert!(ready.protected_packages.contains(&"noctalia".to_owned()));
        assert!(
            ready
                .protected_packages
                .contains(&"xdg-desktop-portal-hyprland".to_owned())
        );

        // Disable modeset and plant a stale hyprland-uwsm.desktop without TryExec=uwsm.
        fs::write(&modeset_path, "N\n").expect("write modeset N");
        let uwsm_desktop = root.path(HYPRLAND_UWSM_SESSION_DESKTOP);
        fs::write(&uwsm_desktop, "[Desktop Entry]\nName=Hyprland (UWSM)\n")
            .expect("write uwsm desktop");

        let degraded = assess_hyprland_session_readiness(&full_installed, &root, true);
        assert!(!degraded.session_ready);
        assert_eq!(degraded.nvidia_drm_modeset_enabled, Some(false));
        assert!(
            degraded
                .warnings
                .iter()
                .any(|w| w.contains("nvidia_drm.modeset=Y"))
        );
        assert!(degraded.stale_uwsm_session_warning.is_some());

        // Debian's `hyprland` package ships hyprland-uwsm.desktop WITH `TryExec=uwsm`,
        // which display managers hide automatically — must NOT trigger a false alarm.
        fs::write(
            &uwsm_desktop,
            "[Desktop Entry]\nName=Hyprland (uwsm-managed)\nExec=uwsm start -e -D Hyprland hyprland.desktop\nTryExec=uwsm\n",
        )
        .expect("write TryExec-guarded uwsm desktop");
        let guarded = assess_hyprland_session_readiness(&full_installed, &root, true);
        assert!(guarded.stale_uwsm_session_warning.is_none());

        // Without NVIDIA, modeset and nvidia-vaapi-driver are not required.
        let non_nvidia_pkgs = vec![
            pkg("hyprland"),
            pkg("hyprlock"),
            pkg("hypridle"),
            pkg("xdg-desktop-portal-hyprland"),
            pkg("foot"),
            pkg("hyprpolkitagent"),
            pkg("noctalia"),
            pkg("xwayland"),
        ];
        let amd_ready = assess_hyprland_session_readiness(&non_nvidia_pkgs, &root, false);
        assert!(amd_ready.session_ready);
        assert_eq!(amd_ready.nvidia_drm_modeset_enabled, None);
    }

    #[test]
    fn hyprland_plan_lifeline_blocks_all_critical_session_removals() {
        let installed = vec![
            pkg("hyprland"),
            pkg("hyprlock"),
            pkg("noctalia"),
            pkg("xdg-desktop-portal-hyprland"),
            pkg("hyprpolkitagent"),
            pkg("kitty"),
        ];

        for target in [
            "hyprland",
            "hyprlock",
            "noctalia",
            "xdg-desktop-portal-hyprland",
            "hyprpolkitagent",
            "kitty",
        ] {
            let verdict = check_hyprland_plan_lifeline(&installed, &[target]);
            assert!(verdict.blocked, "expected block when removing {target}");
            assert!(verdict.wait_one_run_recommended);
            assert!(verdict.affected_protected.contains(&target.to_owned()));
            assert!(
                verdict
                    .advice
                    .as_deref()
                    .is_some_and(|a| a.contains("wait one run"))
            );
        }

        // Removing one of two polkit agents or one of two terminals is allowed.
        let redundant = vec![
            pkg("hyprland"),
            pkg("hyprlock"),
            pkg("noctalia"),
            pkg("xdg-desktop-portal-hyprland"),
            pkg("hyprpolkitagent"),
            pkg("polkit-kde-agent-1"),
            pkg("kitty"),
            pkg("foot"),
        ];
        let ok_verdict = check_hyprland_plan_lifeline(&redundant, &["polkit-kde-agent-1", "foot"]);
        assert!(!ok_verdict.blocked);
        assert!(!ok_verdict.wait_one_run_recommended);
        assert!(ok_verdict.violations.is_empty());
        assert!(ok_verdict.advice.is_none());
    }

    #[test]
    fn gpu_aware_hyprland_hardware_planner_covers_nvidia_hybrid_amd_and_intel() {
        // Single NVIDIA (Turing+, Lua): HYPRLAND_NO_RT=1, no global GBM_BACKEND, hardware cursors on.
        let single_nv = plan_hyprland_hardware(&HyprlandHardwareOptions {
            gpu: GpuProfile::SingleNvidia,
            style: HyprConfigStyle::Lua,
            nvidia_vaapi_driver_installed: true,
            glx_needs_nvidia_vendor_override: false,
            pre_turing_nvidia: false,
            hybrid_dgpu_has_connected_outputs: false,
        });
        assert_eq!(single_nv.hw_dropin_rel_path, "modules/debian-update-hw.lua");
        assert!(single_nv.hw_dropin_content.starts_with(MANAGED_HEADER_LUA));
        assert!(single_nv.hw_dropin_content.contains("HYPRLAND_NO_RT"));
        assert!(single_nv.hw_dropin_content.contains("LIBVA_DRIVER_NAME"));
        assert!(single_nv.hw_dropin_content.contains("NVD_BACKEND"));
        assert!(!single_nv.hw_dropin_content.contains("GBM_BACKEND"));
        assert!(
            !single_nv
                .hw_dropin_content
                .contains("__GLX_VENDOR_LIBRARY_NAME")
        );
        assert!(!single_nv.no_hardware_cursors);
        assert!(single_nv.prime_run_script.is_none());

        // Pre-Turing Single NVIDIA (Conf): enables no_hardware_cursors and GLX override when needed.
        let pre_turing = plan_hyprland_hardware(&HyprlandHardwareOptions {
            gpu: GpuProfile::SingleNvidia,
            style: HyprConfigStyle::Conf,
            nvidia_vaapi_driver_installed: false,
            glx_needs_nvidia_vendor_override: true,
            pre_turing_nvidia: true,
            hybrid_dgpu_has_connected_outputs: false,
        });
        assert_eq!(pre_turing.hw_dropin_rel_path, "debian-update-hw.conf");
        assert!(pre_turing.hw_dropin_content.starts_with(MANAGED_HEADER));
        assert!(pre_turing.no_hardware_cursors);
        assert!(
            pre_turing
                .hw_dropin_content
                .contains("no_hardware_cursors = true")
        );
        assert!(
            pre_turing
                .hw_dropin_content
                .contains("__GLX_VENDOR_LIBRARY_NAME,nvidia")
        );
        assert!(!pre_turing.hw_dropin_content.contains("LIBVA_DRIVER_NAME"));
        assert!(!pre_turing.hw_dropin_content.contains("GBM_BACKEND"));

        // Hybrid laptop: AQ_DRM_DEVICES via /dev/dri/by-path/, zero global NVIDIA vars, prime-run script.
        let igpu = "/dev/dri/by-path/pci-0000:00:02.0-card".to_owned();
        let dgpu = "/dev/dri/by-path/pci-0000:01:00.0-card".to_owned();
        let hybrid = plan_hyprland_hardware(&HyprlandHardwareOptions {
            gpu: GpuProfile::HybridNvidia {
                igpu_by_path: igpu.clone(),
                dgpu_by_path: dgpu.clone(),
            },
            style: HyprConfigStyle::Lua,
            nvidia_vaapi_driver_installed: true,
            glx_needs_nvidia_vendor_override: true,
            pre_turing_nvidia: false,
            hybrid_dgpu_has_connected_outputs: true,
        });
        assert!(hybrid.hw_dropin_content.contains(&format!("{igpu}:{dgpu}")));
        assert!(!hybrid.hw_dropin_content.contains("GBM_BACKEND"));
        assert!(!hybrid.hw_dropin_content.contains("LIBVA_DRIVER_NAME"));
        assert!(
            !hybrid
                .hw_dropin_content
                .contains("__GLX_VENDOR_LIBRARY_NAME")
        );
        let prime = hybrid.prime_run_script.expect("debian-prime-run script");
        assert!(prime.contains(MANAGED_HEADER));
        assert!(prime.contains("__NV_PRIME_RENDER_OFFLOAD=1"));
        assert!(prime.contains("__GLX_VENDOR_LIBRARY_NAME=nvidia"));

        // AMD and Intel: minimal clean config without NVIDIA variables.
        for gpu in [GpuProfile::Amd, GpuProfile::Intel] {
            let plan = plan_hyprland_hardware(&HyprlandHardwareOptions {
                gpu,
                style: HyprConfigStyle::Lua,
                nvidia_vaapi_driver_installed: false,
                glx_needs_nvidia_vendor_override: false,
                pre_turing_nvidia: false,
                hybrid_dgpu_has_connected_outputs: false,
            });
            assert!(!plan.no_hardware_cursors);
            assert!(plan.prime_run_script.is_none());
            assert!(!plan.hw_dropin_content.contains("nvidia"));
            assert!(
                plan.hw_dropin_content
                    .contains("ELECTRON_OZONE_PLATFORM_HINT")
            );
        }
    }

    #[test]
    fn hyprland_modular_templates_are_sanitized_and_support_lua_conf_and_chassis() {
        let lua_cfg = HyprlandTemplateConfig {
            hw_options: HyprlandHardwareOptions {
                gpu: GpuProfile::Amd,
                style: HyprConfigStyle::Lua,
                nvidia_vaapi_driver_installed: false,
                glx_needs_nvidia_vendor_override: false,
                pre_turing_nvidia: false,
                hybrid_dgpu_has_connected_outputs: false,
            },
            chassis: ChassisProfile::Laptop,
            kb_layout: "no".to_owned(),
            terminal: "kitty".to_owned(),
            file_manager: "dolphin".to_owned(),
            use_hyprpaper: true,
        };
        let lua_files = render_hyprland_templates(&lua_cfg);

        let entry = lua_files
            .iter()
            .find(|f| f.rel_path == "hypr/hyprland.lua")
            .expect("hyprland.lua");
        assert!(entry.managed);
        assert!(entry.content.starts_with(MANAGED_HEADER_LUA));
        assert!(entry.content.contains("pcall(require"));
        let user_pos = entry.content.find("modules.user").expect("modules.user");
        let hw_pos = entry
            .content
            .find("modules.debian-update-hw")
            .expect("debian-update-hw");
        assert!(user_pos > hw_pos, "user.lua must be loaded last");

        let monitors = lua_files
            .iter()
            .find(|f| f.rel_path == "hypr/modules/monitors.lua")
            .expect("monitors.lua");
        assert!(!monitors.managed);
        assert!(monitors.content.contains("monitor = , preferred, auto, 1"));
        assert!(monitors.content.contains("nwg-displays"));

        let user = lua_files
            .iter()
            .find(|f| f.rel_path == "hypr/modules/user.lua")
            .expect("user.lua");
        assert!(!user.managed);

        let laptop_idle = render_hypridle_conf(ChassisProfile::Laptop);
        assert!(laptop_idle.contains("timeout = 150"));
        assert!(laptop_idle.contains("timeout = 300"));
        assert!(laptop_idle.contains("timeout = 330"));

        let desktop_idle = render_hypridle_conf(ChassisProfile::DesktopOled);
        assert!(desktop_idle.contains("timeout = 180"));
        assert!(desktop_idle.contains("ignore_dbus_inhibit = false"));
        assert!(!desktop_idle.contains("brightnessctl"));

        // Verify Conf style renders classic files as well.
        let mut conf_cfg = lua_cfg;
        conf_cfg.hw_options.style = HyprConfigStyle::Conf;
        conf_cfg.chassis = ChassisProfile::DesktopOled;
        let conf_files = render_hyprland_templates(&conf_cfg);
        assert!(
            conf_files
                .iter()
                .any(|f| f.rel_path == "hypr/hyprland.conf")
        );
        assert!(
            conf_files
                .iter()
                .any(|f| f.rel_path == "hypr/monitors.conf" && !f.managed)
        );
        assert!(
            conf_files
                .iter()
                .any(|f| f.rel_path == "hypr/user.conf" && !f.managed)
        );

        // Sanitization check across every rendered Lua and Conf template.
        for file in lua_files.iter().chain(conf_files.iter()) {
            assert!(
                file.content.is_ascii(),
                "template {} must be plain ASCII",
                file.rel_path
            );
            let lower = file.content.to_ascii_lowercase();
            assert!(!lower.contains("yast"));
            assert!(!file.content.contains("DP-"));
            assert!(!file.content.contains("HDMI-"));
            assert!(!lower.contains("arch-logo"));
            assert!(!lower.contains("cachyos"));
            assert!(!lower.contains("/home/"));
            if file.managed {
                assert!(
                    is_managed_config_content(&file.content),
                    "managed file {} must carry managed header",
                    file.rel_path
                );
            }
        }
    }

    #[test]
    fn noctalia_config_renderer_filters_discovered_desktop_pins_and_is_sanitized() {
        let tmp = TempDirGuard::new("noctalia-desktop-scan");
        let apps_dir = tmp.path().join("applications");
        fs::create_dir_all(&apps_dir).expect("mkdir applications");
        fs::write(apps_dir.join("foot.desktop"), "[Desktop Entry]\n").expect("foot");
        fs::write(
            apps_dir.join("org.kde.dolphin.desktop"),
            "[Desktop Entry]\n",
        )
        .expect("dolphin");
        fs::write(
            apps_dir.join("debian-update-gui.desktop"),
            "[Desktop Entry]\n",
        )
        .expect("debian-update-gui");
        fs::write(apps_dir.join("README.txt"), "ignore").expect("readme");

        let discovered = discover_desktop_entries(&apps_dir);
        assert_eq!(
            discovered,
            vec![
                "debian-update-gui".to_owned(),
                "foot".to_owned(),
                "org.kde.dolphin".to_owned()
            ]
        );

        let rendered = render_noctalia_config(&NoctaliaConfigOptions {
            discovered_desktop_ids: discovered,
            ..NoctaliaConfigOptions::default()
        });

        assert!(rendered.starts_with(MANAGED_HEADER));
        assert!(rendered.contains("config_version = 20"));
        assert!(rendered.contains("builtin = \"Tokyo-Night\""));
        assert!(rendered.contains("transparency_mode = \"glass\""));
        assert!(rendered.contains("font_family = \"Inter\""));
        assert!(rendered.contains("polkit_agent = true"));
        assert!(rendered.contains("settings_window_translucent = true"));
        assert!(!rendered.contains("mono_font_family"));
        assert!(rendered.contains("[dock]\nenabled = true"));
        assert!(rendered.contains("ui_scale = 1.15"));
        assert!(rendered.contains("font_scale = 1.25"));
        assert!(rendered.contains("font_weight = 600"));
        assert!(rendered.contains("panel_overlap = 0"));
        assert!(rendered.contains("cross_axis_padding = 6"));
        assert!(rendered.contains("main_axis_padding = 15"));
        assert!(rendered.contains("margin_edge = 6"));
        assert!(rendered.contains("margin_ends = 6"));
        assert!(rendered.contains("[widget.clock]\nfont_weight = 700\nscale = 1.1"));
        assert!(rendered.contains("[calendar]\ndedupe_events = true\nenabled = false"));
        assert!(rendered.contains("auto_locate = false"));
        assert!(rendered.contains(NOCTALIA_DEBIAN_LOGO_PATH));
        assert!(
            rendered.contains("pinned = [ \"foot\", \"org.kde.dolphin\", \"debian-update-gui\" ]")
        );
        // Zero dead pins, zero proprietary fonts, zero personal Norse tools/plugins, zero Arch/CachyOS logos.
        assert!(!rendered.contains("kitty"));
        assert!(!rendered.contains("firefox"));
        assert!(!rendered.contains("SF Pro"));
        assert!(!rendered.contains("icedrop"));
        assert!(!rendered.contains("norsehyprsettings"));
        assert!(!rendered.contains("norsedigits"));
        assert!(!rendered.contains("norsetext"));
        assert!(!rendered.contains("norsepdf"));
        assert!(!rendered.contains("battlenet"));
        assert!(!rendered.contains("ea-app"));
        assert!(!rendered.to_ascii_lowercase().contains("arch-logo"));
        assert!(!rendered.to_ascii_lowercase().contains("cachyos"));
        assert!(!rendered.contains("[wallpaper.monitors."));
        assert!(rendered.is_ascii());
    }

    #[test]
    fn curated_config_profiles_and_renderers_cover_mangohud_and_gamemode() {
        for id in [
            "hyprland-noctalia",
            "hyprland",
            "noctalia",
            "mangohud",
            "gamemode",
            "ananicy-cpp",
            "scx",
        ] {
            assert!(
                curated_config_profile(id).is_some(),
                "expected curated config profile for {id}"
            );
        }
        assert!(curated_config_profile("steam").is_none());

        let mh_files = render_curated_app_user_configs("mangohud").expect("mangohud config");
        assert_eq!(mh_files.len(), 1);
        assert_eq!(mh_files[0].rel_path, "MangoHud/MangoHud.conf");
        assert!(mh_files[0].content.starts_with(MANAGED_HEADER));
        assert!(mh_files[0].content.contains("background_alpha=0.55"));
        assert!(mh_files[0].content.contains("toggle_hud=Shift_R+F12"));

        let gm_files = render_curated_app_user_configs("gamemode").expect("gamemode config");
        assert_eq!(gm_files.len(), 1);
        assert_eq!(gm_files[0].rel_path, "gamemode.ini");
        assert!(gm_files[0].content.starts_with(MANAGED_HEADER));
        assert!(gm_files[0].content.contains("renice=10"));
        assert!(gm_files[0].content.contains("ioprio=0"));

        assert!(render_curated_app_user_configs("unknown-app").is_err());
    }

    #[test]
    fn user_config_deploy_planner_protects_user_files_and_refuses_root() {
        let tmp = TempDirGuard::new("user-deploy-plan");
        let cfg_root = tmp.path();
        let stamp = "20261122-163000";

        let files = vec![
            RenderedConfigFile {
                rel_path: "hypr/hyprland.lua".to_owned(),
                managed: true,
                content: format!("{MANAGED_HEADER_LUA}\n-- new content\n"),
            },
            RenderedConfigFile {
                rel_path: "hypr/modules/env.lua".to_owned(),
                managed: true,
                content: format!("{MANAGED_HEADER_LUA}\n-- unchanged\n"),
            },
            RenderedConfigFile {
                rel_path: "noctalia/config.toml".to_owned(),
                managed: true,
                content: format!("{MANAGED_HEADER}\nconfig_version = 15\n"),
            },
            RenderedConfigFile {
                rel_path: "hypr/modules/user.lua".to_owned(),
                managed: false,
                content: "-- blank user overrides\n".to_owned(),
            },
            RenderedConfigFile {
                rel_path: "hypr/hyprlock.conf".to_owned(),
                managed: true,
                content: format!("{MANAGED_HEADER}\n# new lock\n"),
            },
        ];

        // Refuses root immediately.
        let root_err = plan_user_config_deploy(cfg_root, &files, stamp, false, true)
            .expect_err("must refuse root");
        assert!(root_err.contains("root"));

        // Rejects malformed backup stamp.
        assert!(plan_user_config_deploy(cfg_root, &files, "2026-11-22", false, false).is_err());

        // Populate pre-existing files in tempdir:
        // 1. hypr/hyprland.lua: existing managed file with older content -> UpdateManaged
        fs::create_dir_all(cfg_root.join("hypr/modules")).expect("mkdir hypr/modules");
        fs::create_dir_all(cfg_root.join("noctalia")).expect("mkdir noctalia");
        fs::write(
            cfg_root.join("hypr/hyprland.lua"),
            format!("{MANAGED_HEADER_LUA}\n-- old content\n"),
        )
        .expect("write managed lua");
        // 2. hypr/modules/env.lua: existing managed file with identical content -> Unchanged
        fs::write(
            cfg_root.join("hypr/modules/env.lua"),
            format!("{MANAGED_HEADER_LUA}\n-- unchanged\n"),
        )
        .expect("write unchanged lua");
        // 3. noctalia/config.toml: user-edited without managed header -> SkipUserOwned (or BackupAndReplace)
        fs::write(
            cfg_root.join("noctalia/config.toml"),
            "config_version = 15\n# custom user edits\n",
        )
        .expect("write user noctalia");
        // 4. hypr/modules/user.lua: user-owned template already exists -> ALWAYS SkipUserOwned
        fs::write(
            cfg_root.join("hypr/modules/user.lua"),
            "-- my custom keybinds\n",
        )
        .expect("write user.lua");
        // 5. hypr/hyprlock.conf: does not exist -> Create

        // Without backup-replace consent, user-edited files are never overwritten.
        let safe_plan = plan_user_config_deploy(cfg_root, &files, stamp, false, false)
            .expect("safe deploy plan");
        assert!(safe_plan.has_user_conflicts);
        assert_eq!(safe_plan.files[0].action, UserConfigAction::UpdateManaged);
        assert_eq!(safe_plan.files[1].action, UserConfigAction::Unchanged);
        assert_eq!(
            safe_plan.files[2].action,
            UserConfigAction::SkipUserOwned {
                backup_path: cfg_root.join("noctalia/config.toml.bak-20261122-163000"),
            }
        );
        assert_eq!(
            safe_plan.files[3].action,
            UserConfigAction::SkipUserOwned {
                backup_path: cfg_root.join("hypr/modules/user.lua.bak-20261122-163000"),
            }
        );
        assert_eq!(safe_plan.files[4].action, UserConfigAction::Create);

        // With explicit backup-replace consent, unmanaged noctalia/config.toml gets BackupAndReplace
        // with .bak-YYYYMMDD-HHMMSS, while user-owned user.lua is STILL preserved as SkipUserOwned.
        let backup_plan = plan_user_config_deploy(cfg_root, &files, stamp, true, false)
            .expect("backup deploy plan");
        assert_eq!(
            backup_plan.files[2].action,
            UserConfigAction::BackupAndReplace {
                backup_path: cfg_root.join("noctalia/config.toml.bak-20261122-163000"),
            }
        );
        assert!(matches!(
            backup_plan.files[3].action,
            UserConfigAction::SkipUserOwned { .. }
        ));
    }

    #[test]
    fn noctalia_debian_control_and_chroot_build_plan_enforce_pin_shlibdeps_and_footprint() {
        let control =
            render_noctalia_debian_control("5.3.0", "amd64").expect("render Debian control");
        assert!(control.contains("Package: noctalia\n"));
        assert!(control.contains("Version: 5.3.0-1~norse1\n"));
        assert!(control.contains("Architecture: amd64\n"));
        assert!(control.contains("Depends: ${shlibs:Depends}\n"));
        assert!(control.is_ascii());

        // Rejects v4 and invalid architectures.
        assert!(render_noctalia_debian_control("4.9.0", "amd64").is_err());
        assert!(render_noctalia_debian_control("5.3.0", "amd64\nDepends: evil").is_err());
        assert!(render_noctalia_debian_control("5.3.0", "unknown-arch").is_err());

        let sha = "b".repeat(64);
        let plan = render_noctalia_chroot_build_plan("5.3.0", "amd64", &sha, Some(8_388_608))
            .expect("render chroot build plan");
        assert!(plan.gate_open);
        assert_eq!(plan.arch, "amd64");
        assert_eq!(plan.suite, "sid");
        assert_eq!(plan.spec.deb_filename, "noctalia_5.3.0-1~norse1_amd64.deb");
        assert_eq!(plan.smoke_check, "noctalia --version");
        assert!(
            plan.footprint_allowlist
                .contains(&"/usr/bin/noctalia".to_owned())
        );
        assert!(
            plan.footprint_allowlist
                .contains(&"/usr/share/noctalia/**".to_owned())
        );
        assert!(
            plan.footprint_allowlist
                .contains(&"/usr/share/applications/dev.noctalia.Noctalia.desktop".to_owned())
        );
        assert!(plan.forbidden_prefixes.contains(&"/etc/".to_owned()));

        let joined_steps = plan.steps.join("\n");
        assert!(joined_steps.contains(&sha));
        assert!(joined_steps.contains("mmdebstrap"));
        assert!(joined_steps.contains("-Dsystem_libraries=false"));
        assert!(joined_steps.contains("dpkg-shlibdeps"));
        assert!(joined_steps.contains("dpkg-deb"));
        assert!(joined_steps.contains("noctalia --version"));
        assert!(!joined_steps.contains("sudo"));
        assert!(!joined_steps.contains("tar -C"));

        // Footprint path validator accepts strict allowlist and rejects /etc or stray paths.
        validate_noctalia_footprint_paths(&[
            "/usr/bin/noctalia",
            "/usr/share/noctalia/assets/debian-logo-white.svg",
            "/usr/share/applications/dev.noctalia.Noctalia.desktop",
        ])
        .expect("valid Noctalia footprint");

        let etc_err =
            validate_noctalia_footprint_paths(&["/usr/bin/noctalia", "/etc/noctalia/config.toml"])
                .expect_err("must reject /etc/ files");
        assert!(etc_err.contains("/etc/"));

        assert!(
            validate_noctalia_footprint_paths(&[
                "/usr/bin/noctalia",
                "/usr/lib/x86_64-linux-gnu/libfoo.so",
            ])
            .is_err()
        );
        assert!(
            validate_noctalia_footprint_paths(&[
                "/usr/share/applications/dev.noctalia.Noctalia.desktop",
            ])
            .is_err()
        );
    }

    #[test]
    fn build_noctalia_deb_script_parity_and_safety() {
        let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/2.0/scripts/build-noctalia-deb.sh");
        let content = fs::read_to_string(&script_path)
            .expect("read packaging/2.0/scripts/build-noctalia-deb.sh");

        assert!(content.is_ascii(), "build script must be pure ASCII");
        assert!(content.starts_with("#!/usr/bin/env bash\n"));
        assert!(content.contains("set -euo pipefail"));
        assert!(content.contains("--help"));
        assert!(content.contains("--print-plan"));
        assert!(content.contains("mmdebstrap"));
        assert!(content.contains("-Dsystem_libraries=false"));
        assert!(content.contains("dpkg-shlibdeps"));
        assert!(content.contains("dpkg-deb"));
        assert!(content.contains("noctalia --version"));

        for allowed in NOCTALIA_FOOTPRINT_ALLOWLIST {
            assert!(
                content.contains(allowed),
                "script missing Footprint Guard allowlist entry {allowed}"
            );
        }

        for dep in [
            "meson",
            "ninja-build",
            "g++",
            "dpkg-dev",
            "libwayland-dev",
            "libtomlplusplus-dev",
            "libsdbus-c++-dev",
            "libpipewire-0.3-dev",
            "libical-dev",
            "libjxl-dev",
        ] {
            assert!(
                content.contains(dep),
                "script missing Noctalia build dependency {dep}"
            );
        }

        let lower = content.to_ascii_lowercase();
        assert!(!lower.contains("sudo"), "script must never use sudo");
        assert!(!content.contains("tar -C"), "script must never use tar -C");
        assert!(!lower.contains("yast"));
    }

    #[test]
    fn norse_cursor_type_1_manifests_and_opt_in_hyprland_env_are_brand_clean() {
        assert_eq!(NORSE_CURSOR_THEME_ID, "Norse-Cursor-Type-1");
        assert_eq!(NORSE_CURSOR_DISPLAY_NAME, "Norse Cursor Type 1");

        let manifest = render_cursor_manifest_hl();
        assert!(manifest.contains("name = Norse-Cursor-Type-1\n"));
        assert!(manifest.contains("description = Norse Cursor Type 1 Vector Hyprcursor Theme\n"));
        assert!(manifest.contains("version = 1.0\n"));
        assert!(manifest.contains("cursors_directory = hyprcursors\n"));

        let index = render_cursor_index_theme();
        assert!(index.contains("[Icon Theme]\n"));
        assert!(index.contains("Name=Norse Cursor Type 1\n"));

        // Opt-out returns None and leaves render_hyprland_templates untouched.
        assert_eq!(
            render_hyprland_cursor_env(None, 24, 24).expect("opt-out cursor env"),
            None
        );

        let dropin = render_hyprland_cursor_env(Some(NORSE_CURSOR_THEME_ID), 24, 32)
            .expect("opt-in cursor env")
            .expect("rendered cursor drop-in");
        assert!(dropin.starts_with(MANAGED_HEADER));
        assert!(dropin.contains("env = XCURSOR_THEME,Norse-Cursor-Type-1\n"));
        assert!(dropin.contains("env = XCURSOR_SIZE,24\n"));
        assert!(dropin.contains("env = HYPRCURSOR_THEME,Norse-Cursor-Type-1\n"));
        assert!(dropin.contains("env = HYPRCURSOR_SIZE,32\n"));
        assert!(dropin.contains("cursor {\n    enable_hyprcursor = true\n}"));

        // Zero third-party branding leaks or non-ASCII in all Norse Cursor outputs.
        for text in [&manifest, &index, &dropin] {
            assert!(text.is_ascii());
            let lower = text.to_ascii_lowercase();
            assert!(!lower.contains("arch"));
            assert!(!lower.contains("cachyos"));
            assert!(!lower.contains("mactahoe"));
            assert!(!lower.contains("yast"));
        }

        // Rejects invalid theme IDs and out-of-range sizes.
        assert!(render_hyprland_cursor_env(Some(""), 24, 24).is_err());
        assert!(render_hyprland_cursor_env(Some("../evil"), 24, 24).is_err());
        assert!(render_hyprland_cursor_env(Some("bad\ntheme"), 24, 24).is_err());
        assert!(render_hyprland_cursor_env(Some(NORSE_CURSOR_THEME_ID), 0, 24).is_err());
        assert!(render_hyprland_cursor_env(Some(NORSE_CURSOR_THEME_ID), 24, 256).is_err());

        // Companion template helper preserves existing templates verbatim unless opted in.
        let cfg = HyprlandTemplateConfig {
            hw_options: HyprlandHardwareOptions {
                gpu: GpuProfile::Amd,
                style: HyprConfigStyle::Lua,
                nvidia_vaapi_driver_installed: false,
                glx_needs_nvidia_vendor_override: false,
                pre_turing_nvidia: false,
                hybrid_dgpu_has_connected_outputs: false,
            },
            chassis: ChassisProfile::DesktopOled,
            kb_layout: "us".to_owned(),
            terminal: "kitty".to_owned(),
            file_manager: "thunar".to_owned(),
            use_hyprpaper: false,
        };
        let baseline = render_hyprland_templates(&cfg);
        let default_with_cursor =
            render_hyprland_templates_with_cursor(&cfg, &HyprlandCursorOptions::default())
                .expect("default cursor options");
        assert_eq!(baseline, default_with_cursor);

        let opted_in = render_hyprland_templates_with_cursor(
            &cfg,
            &HyprlandCursorOptions {
                cursor_theme: Some(NORSE_CURSOR_THEME_ID.to_owned()),
                xcursor_size: 24,
                hyprcursor_size: 24,
            },
        )
        .expect("opted-in cursor options");
        assert_eq!(opted_in.len(), baseline.len() + 1);
        assert_eq!(&opted_in[..baseline.len()], baseline.as_slice());
        let cursor_file = opted_in.last().expect("cursor dropin file");
        assert_eq!(cursor_file.rel_path, "hypr/debian-update-cursor.conf");
        assert!(cursor_file.managed);
        assert!(cursor_file.content.contains("Norse-Cursor-Type-1"));
    }

    #[test]
    fn validate_cursor_bundle_dir_accepts_clean_bundle_and_rejects_bloat_or_escaping_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = TempDirGuard::new("cursor-bundle");
        let bundle = tmp.path().join(NORSE_CURSOR_THEME_ID);
        fs::create_dir_all(bundle.join("hyprcursors")).expect("mkdir hyprcursors");
        fs::create_dir_all(bundle.join("cursors")).expect("mkdir cursors");
        fs::write(bundle.join("manifest.hl"), render_cursor_manifest_hl()).expect("manifest.hl");
        fs::write(bundle.join("index.theme"), render_cursor_index_theme()).expect("index.theme");
        fs::write(bundle.join("hyprcursors/left_ptr.hlc"), b"HLC0").expect("left_ptr.hlc");
        fs::write(bundle.join("cursors/left_ptr"), b"Xcur").expect("left_ptr");
        symlink("left_ptr", bundle.join("cursors/default")).expect("internal relative symlink");

        let report = validate_cursor_bundle_dir(&bundle).expect("valid clean bundle");
        assert_eq!(report.hyprcursor_count, 1);
        assert_eq!(report.xcursor_count, 2);

        // Rejects bloat/backup directory like cursors_orig.
        let orig_dir = bundle.join("cursors_orig");
        fs::create_dir_all(&orig_dir).expect("mkdir cursors_orig");
        let bloat_err =
            validate_cursor_bundle_dir(&bundle).expect_err("must reject cursors_orig bloat");
        assert!(bloat_err.contains("cursors_orig"));
        fs::remove_dir_all(&orig_dir).expect("cleanup cursors_orig");

        // Rejects symlink escaping the bundle root.
        let outside_file = tmp.path().join("outside-secret.txt");
        fs::write(&outside_file, "secret").expect("write outside file");
        let escape_link = bundle.join("cursors/escape");
        symlink(&outside_file, &escape_link).expect("escaping symlink");
        let escape_err =
            validate_cursor_bundle_dir(&bundle).expect_err("must reject escaping symlink");
        assert!(escape_err.contains("escapes bundle root"));
        fs::remove_file(&escape_link).expect("cleanup escaping symlink");

        // Rejects missing .hlc files in hyprcursors/.
        fs::remove_file(bundle.join("hyprcursors/left_ptr.hlc")).expect("rm hlc");
        let missing_hlc =
            validate_cursor_bundle_dir(&bundle).expect_err("must reject missing .hlc");
        assert!(missing_hlc.contains(".hlc"));
    }

    #[test]
    fn mesa_strategy_evaluator_enforces_debian_default_nvidia_guard_and_arch_repack_refusal() {
        // Default on every GPU vendor is Debian native mesa.
        for vendor in [
            GpuVendor::Amd,
            GpuVendor::Intel,
            GpuVendor::NvidiaOnly,
            GpuVendor::HybridAmdOrIntelWithNvidia,
        ] {
            let strat = assess_mesa_strategy(vendor, false);
            assert_eq!(strat, MesaStrategy::UseDebianNative);
            assert!(!strat.allows_local_mmdebstrap_build());
        }

        // NVIDIA-only hosts NEVER get local mmdebstrap Mesa builds even when requested.
        let nv_custom = assess_mesa_strategy(GpuVendor::NvidiaOnly, true);
        assert_eq!(nv_custom, MesaStrategy::UseDebianNative);
        assert!(!nv_custom.allows_local_mmdebstrap_build());

        // AMD, Intel, and hybrid hosts may opt into local mmdebstrap Gamescope builds.
        for vendor in [
            GpuVendor::Amd,
            GpuVendor::Intel,
            GpuVendor::HybridAmdOrIntelWithNvidia,
        ] {
            let opt_in = assess_mesa_strategy(vendor, true);
            assert_eq!(opt_in, MesaStrategy::OptionalLocalBuildOnlyForAmdIntel);
            assert!(opt_in.allows_local_mmdebstrap_build());
        }

        // Arch/CachyOS binary Mesa repackaging is unconditionally refused on all hosts.
        for vendor in [
            GpuVendor::Amd,
            GpuVendor::Intel,
            GpuVendor::NvidiaOnly,
            GpuVendor::HybridAmdOrIntelWithNvidia,
        ] {
            for custom in [false, true] {
                let refused = assess_mesa_source_policy(true, vendor, custom);
                assert_eq!(refused, MesaStrategy::RefuseArchBinaryRepack);
                assert!(!refused.allows_local_mmdebstrap_build());
                assert!(refused.rationale().contains("libLLVM.so.23"));
            }
        }

        // Labels and Display are clean ASCII.
        for strat in [
            MesaStrategy::UseDebianNative,
            MesaStrategy::OptionalLocalBuildOnlyForAmdIntel,
            MesaStrategy::RefuseArchBinaryRepack,
        ] {
            assert!(!strat.label().is_empty() && strat.label().is_ascii());
            assert!(!strat.rationale().is_empty() && strat.rationale().is_ascii());
            assert_eq!(strat.to_string(), strat.label());
        }
    }

    #[test]
    fn hyprland_057_lua_noctalia_v5_and_fastfetch_kitty_contract() {
        let cfg = HyprlandTemplateConfig {
            hw_options: HyprlandHardwareOptions {
                gpu: GpuProfile::SingleNvidia,
                style: HyprConfigStyle::Lua,
                nvidia_vaapi_driver_installed: true,
                glx_needs_nvidia_vendor_override: false,
                pre_turing_nvidia: false,
                hybrid_dgpu_has_connected_outputs: false,
            },
            chassis: ChassisProfile::DesktopOled,
            kb_layout: "no".to_owned(),
            terminal: "kitty".to_owned(),
            file_manager: "dolphin".to_owned(),
            use_hyprpaper: false,
        };
        let files = render_hyprland_templates(&cfg);
        for file in files.iter().filter(|f| f.rel_path.ends_with(".lua")) {
            assert!(
                !file.content.contains("require(\"hyprland\")"),
                "Hyprland 0.57+ Lua injects global `hl` and must not require(\"hyprland\") in {}",
                file.rel_path
            );
        }

        let entry = files
            .iter()
            .find(|f| f.rel_path == "hypr/hyprland.lua")
            .expect("hyprland.lua");
        assert!(entry.content.contains("package.path ="));

        let autostart = files
            .iter()
            .find(|f| f.rel_path == "hypr/modules/autostart.lua")
            .expect("autostart.lua");
        assert!(autostart.content.contains("hl.on(\"hyprland.start\""));
        assert!(autostart.content.contains("polkit-kde-authentication-agent-1"));

        let animations = files
            .iter()
            .find(|f| f.rel_path == "hypr/modules/animations.lua")
            .expect("animations.lua");
        assert!(animations.content.contains("hl.curve(\"snappy\", { type = \"bezier\""));
        assert!(animations.content.contains("hl.animation({ leaf = \"windows\""));

        let keybinds = files
            .iter()
            .find(|f| f.rel_path == "hypr/modules/keybinds.lua")
            .expect("keybinds.lua");
        assert!(keybinds.content.contains("hl.dsp.exec_cmd("));
        assert!(keybinds.content.contains("hl.dsp.window.close()"));

        let noctalia = render_noctalia_config(&NoctaliaConfigOptions::default());
        assert!(noctalia.contains("launcher_custom_image ="));
        assert!(noctalia.contains("launcher_custom_image_colorize = false"));
        assert!(noctalia.contains("[widget.launcher]"));
        assert!(noctalia.contains("[osd.kinds]"));

        let ff = render_fastfetch_config();
        assert!(ff.starts_with(MANAGED_HEADER_JSONC));
        assert!(is_managed_config_content(&ff));
        assert!(ff.contains("\"type\": \"kitty\""));
        assert!(ff.contains(FASTFETCH_DEBIAN_LOGO_PATH));
        assert!(ff.contains("\"height\": 15"));
        assert!(!ff.contains("\"width\""));
        assert!(!ff.to_ascii_lowercase().contains("archlinux"));
        assert!(!ff.contains("/home/"));
    }

    #[test]
    fn hyprland_barebones_packages_and_install_list_exclude_noctalia() {
        let expected = [
            "hyprland",
            "hyprlock",
            "hypridle",
            "hyprpaper",
            "hyprpolkitagent",
            "xdg-desktop-portal-hyprland",
            "xdg-desktop-portal-gtk",
            "xwayland",
            "wl-clipboard",
            "kitty",
        ];
        assert_eq!(HYPRLAND_BAREBONES_PACKAGES, expected);
        assert!(!HYPRLAND_BAREBONES_PACKAGES.contains(&"noctalia"));

        // Empty installed set requests all 10 minimal packages.
        let all_needed = hyprland_barebones_install_packages(&[]);
        assert_eq!(all_needed, expected);

        // Existing lifeline terminal omits kitty, and installed packages are skipped.
        let installed = vec![pkg("hyprland"), pkg("alacritty"), pkg("wl-clipboard")];
        let needed = hyprland_barebones_install_packages(&installed);
        assert!(!needed.contains(&"hyprland"));
        assert!(!needed.contains(&"wl-clipboard"));
        assert!(!needed.contains(&"kitty"));
        assert!(!needed.contains(&"noctalia"));
        assert!(needed.contains(&"hyprlock"));
        assert!(needed.contains(&"hypridle"));
        assert!(needed.contains(&"hyprpaper"));
        assert!(needed.contains(&"hyprpolkitagent"));
        assert!(needed.contains(&"xdg-desktop-portal-hyprland"));
        assert!(needed.contains(&"xdg-desktop-portal-gtk"));
        assert!(needed.contains(&"xwayland"));
    }

    #[test]
    fn hyprland_gaming_lua_module_is_vetted_and_excludes_hazards() {
        let cfg = HyprlandTemplateConfig {
            hw_options: HyprlandHardwareOptions {
                gpu: GpuProfile::Amd,
                style: HyprConfigStyle::Lua,
                nvidia_vaapi_driver_installed: false,
                glx_needs_nvidia_vendor_override: false,
                pre_turing_nvidia: false,
                hybrid_dgpu_has_connected_outputs: false,
            },
            chassis: ChassisProfile::DesktopOled,
            kb_layout: "us".to_owned(),
            terminal: "kitty".to_owned(),
            file_manager: "thunar".to_owned(),
            use_hyprpaper: true,
        };
        let files = render_hyprland_templates(&cfg);

        let entry = files
            .iter()
            .find(|f| f.rel_path == "hypr/hyprland.lua")
            .expect("hyprland.lua");
        let gaming_pos = entry
            .content
            .find("safe_require(\"modules.gaming\")")
            .expect("hyprland.lua must safe_require modules.gaming");
        let user_pos = entry
            .content
            .find("safe_require(\"modules.user\")")
            .expect("hyprland.lua must safe_require modules.user");
        assert!(
            gaming_pos < user_pos,
            "modules.gaming must load before modules.user"
        );

        let gaming = files
            .iter()
            .find(|f| f.rel_path == "hypr/modules/gaming.lua")
            .expect("hypr/modules/gaming.lua must be rendered");
        assert!(gaming.managed);
        assert!(gaming.content.starts_with(MANAGED_HEADER_LUA));
        assert!(gaming.content.is_ascii());
        assert!(!gaming.content.contains("require(\"hyprland\")"));

        // Vetted inclusions: automatic game tagging.
        for expected in [
            "xdg_tag = \"proton-game\"",
            "initial_class = \"^steam_app_.*$\"",
            "class = \"^gamescope$\"",
            "class = \"^Minecraft.*$\"",
            "tag = \"+game\"",
            // Verified Hyprland 0.57 core fullscreen rules.
            "border_size = 0",
            "rounding = 0",
            "decorate = false",
            "opaque = true",
            "force_rgbx = true",
            "no_anim = true",
            "no_blur = true",
            "no_dim = true",
            "no_shadow = true",
            "content = \"game\"",
            "idle_inhibit = \"always\"",
            // Floating fullscreen fix.
            "hl.on(\"window.fullscreen\"",
            // Guarded trackTaggedWindows: Noctalia DND + powerprofilesctl capture/restore.
            "trackTaggedWindows",
            "pgrep -x noctalia >/dev/null 2>&1",
            "powerprofilesctl get",
            "saved_power_profile",
            // Optional pure-Lua overrides loader.
            "game-overrides.tsv",
            "no_vrr",
        ] {
            assert!(
                gaming.content.contains(expected),
                "gaming.lua missing expected vetted snippet: {expected}"
            );
        }

        // Strict exclusions: rejected hazards must never appear.
        let lower = gaming.content.to_ascii_lowercase();
        for forbidden in [
            "workspace = 3",
            "fullscreen_state",
            "sync_fullscreen",
            "no_glow",
            "no_wobble",
            "vrr = 3",
            "direct_scanout",
            "/tmp/hypr-tearing-state",
            "tearing",
            "zenity",
            "balanced",
        ] {
            assert!(
                !lower.contains(forbidden),
                "gaming.lua must strictly exclude hazard '{forbidden}'"
            );
        }
    }

    #[test]
    fn hyprland_and_noctalia_templates_sanitize_personal_data_and_include_tray_and_generic_monitor()
    {
        let forbidden_tokens = [
            "dp-2",
            "dp-3",
            "/home/",
            "01_runeforge",
            "11_frostshell",
            "10_hyprsettings",
            "norseparacad",
            "norsehyprsettings",
            "norsedigits",
            "norsetext",
            "norsepdf",
            "norse-screenshot",
            "norse-capture",
            "icedrop",
            "ssd1",
            "ssd2",
        ];

        for style in [HyprConfigStyle::Lua, HyprConfigStyle::Conf] {
            let cfg = HyprlandTemplateConfig {
                hw_options: HyprlandHardwareOptions {
                    gpu: GpuProfile::SingleNvidia,
                    style,
                    nvidia_vaapi_driver_installed: true,
                    glx_needs_nvidia_vendor_override: false,
                    pre_turing_nvidia: false,
                    hybrid_dgpu_has_connected_outputs: false,
                },
                chassis: ChassisProfile::DesktopOled,
                kb_layout: "no".to_owned(),
                terminal: "konsole".to_owned(),
                file_manager: "dolphin".to_owned(),
                use_hyprpaper: false,
            };
            let files = render_hyprland_templates(&cfg);

            for file in &files {
                let lower = file.content.to_ascii_lowercase();
                for token in forbidden_tokens {
                    assert!(
                        !lower.contains(token),
                        "template {} leaked forbidden token '{token}'",
                        file.rel_path
                    );
                }
                for word in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
                    assert!(
                        word != "tux",
                        "template {} leaked personal username '{word}'",
                        file.rel_path
                    );
                }
            }

            match style {
                HyprConfigStyle::Lua => {
                    let autostart = files
                        .iter()
                        .find(|f| f.rel_path == "hypr/modules/autostart.lua")
                        .expect("autostart.lua");
                    assert!(autostart.content.contains("debian-update-tray"));
                    assert!(autostart.content.contains("noctalia"));

                    let monitors = files
                        .iter()
                        .find(|f| f.rel_path == "hypr/modules/monitors.lua")
                        .expect("monitors.lua");
                    assert!(monitors.content.contains("monitor = , preferred, auto, 1"));
                    assert!(monitors.content.contains(
                        "hl.monitor({ output = \"\", mode = \"preferred\", position = \"auto\", scale = 1 })"
                    ));

                    let appearance = files
                        .iter()
                        .find(|f| f.rel_path == "hypr/modules/appearance.lua")
                        .expect("appearance.lua");
                    assert!(appearance.content.contains("disable_watchdog_warning = true"));
                    assert!(appearance.content.contains("cm_auto_hdr = 0"));

                    let hw = files
                        .iter()
                        .find(|f| f.rel_path == "hypr/modules/debian-update-hw.lua")
                        .expect("debian-update-hw.lua");
                    assert!(hw.content.contains("LIBVA_DRIVER_NAME"));
                    assert!(hw.content.contains("NVD_BACKEND"));
                }
                HyprConfigStyle::Conf => {
                    let main_conf = files
                        .iter()
                        .find(|f| f.rel_path == "hypr/hyprland.conf")
                        .expect("hyprland.conf");
                    assert!(main_conf.content.contains("exec-once = debian-update-tray"));
                    assert!(main_conf.content.contains("noctalia"));
                    assert!(main_conf.content.contains("rounding = 12"));

                    let monitors = files
                        .iter()
                        .find(|f| f.rel_path == "hypr/monitors.conf")
                        .expect("monitors.conf");
                    assert!(monitors.content.contains("monitor = , preferred, auto, 1"));
                }
            }
        }

        // Validate Noctalia v5 config.toml syntax structure and privacy sanitization.
        let noctalia = render_noctalia_config(&NoctaliaConfigOptions {
            discovered_desktop_ids: vec![
                "org.kde.konsole".to_owned(),
                "org.kde.dolphin".to_owned(),
                "firefox".to_owned(),
                "debian-update-gui".to_owned(),
            ],
            ..NoctaliaConfigOptions::default()
        });
        let noc_lower = noctalia.to_ascii_lowercase();
        for token in forbidden_tokens {
            assert!(
                !noc_lower.contains(token),
                "noctalia config.toml leaked forbidden token '{token}'"
            );
        }
        assert!(!noc_lower.contains("/home/"));
        for raw_line in noctalia.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                assert!(
                    line.ends_with(']') && line.len() > 2,
                    "invalid TOML section header: {line}"
                );
            } else {
                let (k, v) = line
                    .split_once('=')
                    .unwrap_or_else(|| panic!("invalid TOML assignment: {line}"));
                assert!(!k.trim().is_empty(), "empty TOML key in: {line}");
                assert!(!v.trim().is_empty(), "empty TOML value in: {line}");
            }
        }

        // Validate Fastfetch JSONC parses as strict JSON once comment lines are stripped.
        let ff_jsonc = render_fastfetch_config();
        let ff_json: String = ff_jsonc
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed: serde_json::Value =
            serde_json::from_str(&ff_json).expect("fastfetch config must be valid JSON");
        assert!(parsed.is_object());
        assert!(!ff_jsonc.to_ascii_lowercase().contains("/home/"));
    }

    fn detect_curated_test_profile(
        label: &str,
        os_release: &str,
        sources_path: &str,
        sources_content: &str,
        extra_files: &[(&str, &str)],
    ) -> DistroProfile {
        let dir = crate::testkit::TempDir::new(label).expect("tempdir");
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
        fs::create_dir_all(root.path("/run/systemd/system")).expect("mkdir systemd");
        DistroProfile::detect(&root)
    }

    #[test]
    fn trixie_backports_omits_gamescope_and_ubuntu_omits_desktop_base() {
        assert!(!HYPRLAND_TRIXIE_BACKPORTS_PACKAGES.contains(&"gamescope"));
        assert!(HYPRLAND_TRIXIE_BACKPORTS_PACKAGES.contains(&"hyprland"));

        let debian = detect_curated_test_profile(
            "cur-deb-trixie",
            "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
            "/etc/apt/sources.list.d/debian.sources",
            "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: trixie\nComponents: main\n",
            &[],
        );
        let deb_pkgs = hyprland_session_packages_for_distro(&debian);
        assert!(deb_pkgs.contains(&"desktop-base"));

        let ubuntu = detect_curated_test_profile(
            "cur-ubu-stonking",
            "ID=ubuntu\nVERSION_ID=\"26.10\"\nVERSION_CODENAME=stonking\n",
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: stonking\nComponents: main universe\n",
            &[],
        );
        let ubu_pkgs = hyprland_session_packages_for_distro(&ubuntu);
        assert!(!ubu_pkgs.contains(&"desktop-base"));
        assert!(ubu_pkgs.contains(&"hyprland"));
    }

    #[test]
    fn hyprland_recipes_cover_noble_opt_resolute_conf_and_stonking_lua() {
        let empty = BTreeSet::new();

        // Ubuntu 24.04 Noble -> IsolatedOptBundle + WarnGate + host universe plumbing
        let noble = detect_curated_test_profile(
            "cur-noble",
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\nComponents: main universe\n",
            &[],
        );
        let noble_recipe = plan_hyprland_noctalia_recipe(&noble, &empty);
        assert_eq!(noble_recipe.tier, HyprlandRecipeTier::IsolatedOptBundle);
        assert!(matches!(
            noble_recipe.verdict,
            ShieldVerdict::WarnGate {
                warn_code: "noble-isolated-opt-bundle",
                ..
            }
        ));
        assert_eq!(
            noble_recipe.opt_bundle_prefix,
            Some("/opt/norse-apps/hyprland-noctalia")
        );
        assert_eq!(noble_recipe.required_archive_component, Some("universe"));
        assert!(noble_recipe.noctalia_apt_source.is_none());
        assert_eq!(
            noble_recipe.session_packages,
            HYPRLAND_NOBLE_HOST_PLUMBING_PACKAGES
        );
        assert!(!noble_recipe.session_packages.contains(&"desktop-base"));

        // Ubuntu 26.04 Resolute -> Conf syntax (0.53.3+ds-4)
        let resolute = detect_curated_test_profile(
            "cur-resolute",
            "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\n",
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: resolute\nComponents: main universe\n",
            &[],
        );
        let res_recipe = plan_hyprland_noctalia_recipe(&resolute, &empty);
        assert_eq!(res_recipe.tier, HyprlandRecipeTier::BackportsOrRepoRecipe);
        assert_eq!(res_recipe.min_hyprland_version, "0.53.0");
        assert_eq!(res_recipe.config_style, HyprConfigStyle::Conf);
        assert!(!res_recipe.session_packages.contains(&"desktop-base"));

        // Ubuntu 26.10 Stonking -> Lua syntax (0.56.2+ds-1) + noctalia-stonking.sources
        let stonking = detect_curated_test_profile(
            "cur-stonking",
            "ID=ubuntu\nVERSION_ID=\"26.10\"\nVERSION_CODENAME=stonking\n",
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: stonking\nComponents: main universe\n",
            &[],
        );
        let stonk_recipe = plan_hyprland_noctalia_recipe(&stonking, &empty);
        assert_eq!(stonk_recipe.tier, HyprlandRecipeTier::BackportsOrRepoRecipe);
        assert_eq!(stonk_recipe.min_hyprland_version, "0.56.0");
        assert_eq!(stonk_recipe.config_style, HyprConfigStyle::Lua);
        assert!(!stonk_recipe.session_packages.contains(&"desktop-base"));
        let stonk_src = stonk_recipe
            .noctalia_apt_source
            .expect("stonking noctalia source");
        assert_eq!(stonk_src.suite, "stonking");
        assert_eq!(
            stonk_src.dropin_path,
            "/etc/apt/sources.list.d/noctalia-stonking.sources"
        );
        assert_eq!(stonk_src.mmdebstrap_fallback_suite, "stonking");
        assert_eq!(mmdebstrap_suite_for_distro(&stonking), Some("stonking"));
        let stonk_chroot = render_noctalia_chroot_build_plan_for_distro(
            &stonking,
            "5.6.0",
            "amd64",
            &"c".repeat(64),
            None,
        )
        .expect("stonking chroot plan");
        assert_eq!(stonk_chroot.suite, "stonking");
        assert!(stonk_chroot
            .steps
            .iter()
            .any(|s| s.contains("--components=main,universe stonking <workdir>/chroot")));
    }

    #[test]
    fn fastfetch_and_catalog_adapt_per_distro() {
        let deb_ff = render_fastfetch_config_for_distro(DistroKind::Debian);
        assert!(deb_ff.contains(FASTFETCH_DEBIAN_LOGO_PATH));

        for kind in [
            DistroKind::Ubuntu,
            DistroKind::Kubuntu,
            DistroKind::LinuxMint,
            DistroKind::PopOs,
        ] {
            let ff = render_fastfetch_config_for_distro(kind);
            assert!(!ff.contains(FASTFETCH_DEBIAN_LOGO_PATH));
            assert!(ff.contains("\"type\": \"auto\""));
            let json_body: String = ff
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            let parsed: serde_json::Value =
                serde_json::from_str(&json_body).expect("ubuntu fastfetch valid json");
            assert!(parsed.is_object());
        }

        let pop_noble = detect_curated_test_profile(
            "cur-pop-noble",
            "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"24.04\"\nUBUNTU_CODENAME=noble\n",
            "/etc/apt/sources.list.d/system.sources",
            "Types: deb\nURIs: http://apt.pop-os.org/ubuntu\nSuites: noble\nComponents: main universe multiverse\n",
            &[
                ("/etc/kernelstub/configuration", "{\"user\":{}}\n"),
                (
                    "/var/lib/dpkg/status",
                    "Package: system76-scheduler\nStatus: install ok installed\nVersion: 1.0\n\n",
                ),
            ],
        );
        let pop_catalog = catalog_for_distro(&pop_noble);
        let steam = pop_catalog
            .iter()
            .find(|e| e.id == "steam")
            .expect("steam entry");
        assert_eq!(steam.package_or_ref, "steam-installer | steam-launcher");
        assert!(steam.source_hint.contains("multiverse"));

        for blocked_id in ["ananicy-cpp", "scx", "hyprland", "noctalia"] {
            let entry = pop_catalog
                .iter()
                .find(|e| e.id == blocked_id)
                .expect("catalog entry");
            assert!(!entry.permitted, "{blocked_id} must be blocked on Pop!_OS");
        }
    }

    #[test]
    fn kubuntu_fastfetch_and_noctalia_logo_and_kde_terminal_pin() {
        let kubuntu_ff = render_fastfetch_config_for_distro(DistroKind::Kubuntu);
        assert!(kubuntu_ff.contains("\"source\": \"kubuntu\""));
        assert!(kubuntu_ff.contains("\"type\": \"auto\""));
        assert!(!kubuntu_ff.contains(FASTFETCH_DEBIAN_LOGO_PATH));

        let ubuntu_ff = render_fastfetch_config_for_distro(DistroKind::Ubuntu);
        assert!(ubuntu_ff.contains("\"type\": \"auto\""));
        assert!(!ubuntu_ff.contains("\"source\":"));

        let lmde_ff = render_fastfetch_config_for_distro(DistroKind::Lmde);
        assert!(lmde_ff.contains("\"source\": \"linuxmint\""));

        let dir = crate::testkit::TempDir::new("cur-noctalia-logos").expect("tempdir");
        let root = SysRoot::at(dir.path());
        assert_eq!(
            noctalia_logo_path_for_distro(DistroKind::Debian, &root),
            NOCTALIA_DEBIAN_LOGO_PATH
        );
        assert_eq!(
            noctalia_logo_path_for_distro(DistroKind::UnknownDebianLike, &root),
            NOCTALIA_DEBIAN_LOGO_PATH
        );

        let kubuntu_fallback = noctalia_logo_path_for_distro(DistroKind::Kubuntu, &root);
        assert_ne!(kubuntu_fallback, NOCTALIA_DEBIAN_LOGO_PATH);
        assert_eq!(
            kubuntu_fallback,
            "/usr/share/icons/hicolor/scalable/apps/debian-update-kubuntu.svg"
        );

        let start_here = root.path("/usr/share/icons/hicolor/scalable/places/start-here-kubuntu.svg");
        fs::create_dir_all(start_here.parent().expect("parent")).expect("mkdir");
        fs::write(&start_here, "<svg/>").expect("write kubuntu svg");
        assert_eq!(
            noctalia_logo_path_for_distro(DistroKind::Kubuntu, &root),
            "/usr/share/icons/hicolor/scalable/places/start-here-kubuntu.svg"
        );

        assert_eq!(
            noctalia_logo_path_for_distro(DistroKind::PopOs, &root),
            "/usr/share/icons/hicolor/scalable/apps/debian-update-pop-os.svg"
        );

        let discovered = vec![
            "kitty".to_owned(),
            "org.kde.konsole".to_owned(),
            "org.kde.dolphin".to_owned(),
            "debian-update-gui".to_owned(),
        ];
        let default_noctalia = render_noctalia_config(&NoctaliaConfigOptions {
            discovered_desktop_ids: discovered.clone(),
            ..NoctaliaConfigOptions::default()
        });
        assert!(default_noctalia.contains("pinned = [ \"kitty\", \"org.kde.dolphin\", \"debian-update-gui\" ]"));

        let kde_noctalia = render_noctalia_config(&NoctaliaConfigOptions {
            prefer_kde_terminal: true,
            discovered_desktop_ids: discovered,
            ..NoctaliaConfigOptions::default()
        });
        assert!(kde_noctalia.contains("pinned = [ \"org.kde.konsole\", \"org.kde.dolphin\", \"debian-update-gui\" ]"));
        assert_eq!(
            select_pinned_desktop_ids(
                &["kitty".to_owned(), "org.kde.konsole".to_owned()],
                true
            ),
            vec!["org.kde.konsole"]
        );
    }
}
