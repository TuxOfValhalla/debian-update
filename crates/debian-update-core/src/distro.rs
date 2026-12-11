//! Read-only host distribution, init system, repository/boot governance, and pure-Rust ELF
//! `SHT_GNU_VERDEF` (`0x6fff_fffd`) host `glibc` profiler (`debian_update_core::distro`).
//!
//! All inspection is strictly read-only, bounded, symlink-safe within [`SysRoot`], and never
//! spawns `lsb_release` or `ldd`.

use crate::cachyos::{self, CpuLevel};
use crate::debbuild;
use crate::nvidia;
use crate::sources::{self, SourcesReport};
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

/// ELF section header type `SHT_GNU_VERDEF` (`0x6fff_fffd`) carrying exported symbol version
/// definitions such as `GLIBC_2.41` or `GLIBCXX_3.4.32`.
pub const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;

/// Maximum bytes read from small identity text files (`/etc/os-release`, `/etc/mx-version`, etc.).
const MAX_IDENTITY_BYTES: u64 = 16 * 1024;

/// Maximum bytes read from `/var/lib/dpkg/status` when checking flavor metapackages and NVIDIA master.
const MAX_DPKG_STATUS_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum bytes read from a single ELF section table, `.gnu.version_d`, or `.dynstr` section.
const MAX_ELF_SECTION_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of ELF section headers scanned.
const MAX_ELF_SHNUM: usize = 4096;

/// Maximum number of `Verdef` / `Verdaux` entries walked (prevents cycles on crafted ELFs).
const MAX_VERDEF_WALK: usize = 4096;

/// Candidate `libc.so.6` paths for the primary 64-bit host architecture.
const HOST_LIBC64_PATHS: [&str; 6] = [
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/aarch64-linux-gnu/libc.so.6",
    "/lib/aarch64-linux-gnu/libc.so.6",
    "/usr/lib64/libc.so.6",
    "/lib64/libc.so.6",
];

/// Candidate `libc.so.6` paths for 32-bit x86 (`i386`) multiarch.
const HOST_LIBC32_PATHS: [&str; 2] = [
    "/usr/lib/i386-linux-gnu/libc.so.6",
    "/lib/i386-linux-gnu/libc.so.6",
];

/// Canonical distribution identity detected from `/etc/os-release`, derivative marker files,
/// and Ubuntu flavor desktop metapackages in `/var/lib/dpkg/status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DistroKind {
    /// Pure Debian GNU/Linux (`ID=debian`, zero derivative marker files).
    Debian,
    /// MX Linux (`ID=mx` or `/etc/mx-version`, even when `/etc/os-release` carries `ID=debian`).
    MxLinux,
    /// Linux Mint Debian Edition (`ID=linuxmint` + Debian base, NOT Ubuntu Mint).
    Lmde,
    /// Linux Mint Ubuntu Edition (`ID=linuxmint` + Ubuntu base).
    LinuxMint,
    /// Devuan GNU+Linux (`ID=devuan` or `/etc/devuan_version`).
    Devuan,
    /// antiX Linux (`/etc/antix-version` without `/etc/mx-version`).
    AntiX,
    /// SparkyLinux (`ID=sparky`).
    Sparky,
    /// Kali Linux (`ID=kali`).
    Kali,
    /// Zorin OS (`ID=zorin`).
    Zorin,
    /// Canonical Ubuntu Desktop/Server (`ID=ubuntu`).
    Ubuntu,
    /// Kubuntu official Ubuntu flavor (`kubuntu-desktop`).
    Kubuntu,
    /// Xubuntu official Ubuntu flavor (`xubuntu-desktop`).
    Xubuntu,
    /// Lubuntu official Ubuntu flavor (`lubuntu-desktop`).
    Lubuntu,
    /// Ubuntu MATE official flavor (`ubuntu-mate-desktop`).
    UbuntuMate,
    /// Ubuntu Budgie official flavor (`ubuntu-budgie-desktop`).
    UbuntuBudgie,
    /// Ubuntu Studio official flavor (`ubuntustudio-desktop`).
    UbuntuStudio,
    /// Ubuntu Cinnamon official flavor (`ubuntucinnamon-desktop`).
    UbuntuCinnamon,
    /// Ubuntu Unity official flavor (`ubuntu-unity-desktop`).
    UbuntuUnity,
    /// Ubuntu Kylin official flavor (`ubuntukylin-desktop`).
    UbuntuKylin,
    /// Edubuntu official flavor (`edubuntu-desktop`).
    Edubuntu,
    /// System76 Pop!_OS (`ID=pop`, `/etc/pop-os/os-release`, or `/etc/kernelstub/configuration`).
    PopOs,
    /// Unrecognized Debian-like or unreadable OS identity — fail closed on privileged mutations.
    UnknownDebianLike,
}

impl DistroKind {
    /// Stable lowercase wire/audit slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Debian => "debian",
            Self::MxLinux => "mx-linux",
            Self::Lmde => "lmde",
            Self::LinuxMint => "linux-mint",
            Self::Devuan => "devuan",
            Self::AntiX => "antix",
            Self::Sparky => "sparky",
            Self::Kali => "kali",
            Self::Zorin => "zorin",
            Self::Ubuntu => "ubuntu",
            Self::Kubuntu => "kubuntu",
            Self::Xubuntu => "xubuntu",
            Self::Lubuntu => "lubuntu",
            Self::UbuntuMate => "ubuntu-mate",
            Self::UbuntuBudgie => "ubuntu-budgie",
            Self::UbuntuStudio => "ubuntu-studio",
            Self::UbuntuCinnamon => "ubuntu-cinnamon",
            Self::UbuntuUnity => "ubuntu-unity",
            Self::UbuntuKylin => "ubuntu-kylin",
            Self::Edubuntu => "edubuntu",
            Self::PopOs => "pop-os",
            Self::UnknownDebianLike => "unknown-debian-like",
        }
    }

    /// Human-readable display name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Debian => "Debian",
            Self::MxLinux => "MX Linux",
            Self::Lmde => "LMDE",
            Self::LinuxMint => "Linux Mint",
            Self::Devuan => "Devuan",
            Self::AntiX => "antiX",
            Self::Sparky => "SparkyLinux",
            Self::Kali => "Kali Linux",
            Self::Zorin => "Zorin OS",
            Self::Ubuntu => "Ubuntu",
            Self::Kubuntu => "Kubuntu",
            Self::Xubuntu => "Xubuntu",
            Self::Lubuntu => "Lubuntu",
            Self::UbuntuMate => "Ubuntu MATE",
            Self::UbuntuBudgie => "Ubuntu Budgie",
            Self::UbuntuStudio => "Ubuntu Studio",
            Self::UbuntuCinnamon => "Ubuntu Cinnamon",
            Self::UbuntuUnity => "Ubuntu Unity",
            Self::UbuntuKylin => "Ubuntu Kylin",
            Self::Edubuntu => "Edubuntu",
            Self::PopOs => "Pop!_OS",
            Self::UnknownDebianLike => "Debian-based Linux",
        }
    }

    /// True ONLY on pure Debian GNU/Linux.
    #[must_use]
    pub const fn is_pure_debian(self) -> bool {
        matches!(self, Self::Debian)
    }

    /// True for Ubuntu and all 10 official Ubuntu flavors.
    #[must_use]
    pub const fn is_ubuntu_official(self) -> bool {
        matches!(
            self,
            Self::Ubuntu
                | Self::Kubuntu
                | Self::Xubuntu
                | Self::Lubuntu
                | Self::UbuntuMate
                | Self::UbuntuBudgie
                | Self::UbuntuStudio
                | Self::UbuntuCinnamon
                | Self::UbuntuUnity
                | Self::UbuntuKylin
                | Self::Edubuntu
        )
    }

    /// True for Ubuntu, official Ubuntu flavors, Pop!_OS, Ubuntu-based Linux Mint, and Zorin OS.
    #[must_use]
    pub const fn is_ubuntu_family(self) -> bool {
        self.is_ubuntu_official() || matches!(self, Self::PopOs | Self::LinuxMint | Self::Zorin)
    }

    /// True for direct Debian derivatives (MX Linux, LMDE, Devuan, antiX, Sparky, Kali).
    #[must_use]
    pub const fn is_debian_derivative(self) -> bool {
        matches!(
            self,
            Self::MxLinux | Self::Lmde | Self::Devuan | Self::AntiX | Self::Sparky | Self::Kali
        )
    }
}

/// Underlying Debian or Ubuntu base release determining core ABI (`t64`, `glibc`, package layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebianBase {
    /// Debian 12 Bookworm (`glibc 2.36`, pre-`t64`; e.g., LMDE 6 Faye, Devuan 5 Daedalus).
    Bookworm12,
    /// Debian 13 Trixie (`glibc 2.41`, `t64` ABI; Debian 13, MX 25 Infinity, LMDE 7 Gigi, Devuan 6).
    Trixie13,
    /// Debian 14 Forky (Testing, `glibc 2.41+`).
    Forky14,
    /// Debian Sid (Unstable, `glibc 2.42+`).
    Sid,
    /// Ubuntu 22.04 LTS Jammy (`glibc 2.35`, Pop!_OS 22.04).
    UbuntuJammy2204,
    /// Ubuntu 24.04 LTS Noble (`glibc 2.39`, `t64` ABI; Ubuntu 24.04, Pop!_OS 24.04 COSMIC, Mint 22).
    UbuntuNoble2404,
    /// Ubuntu interim release (`Oracular` / `Plucky` / `Questing`).
    UbuntuInterim25xx,
    /// Ubuntu 26.04 LTS Resolute (`glibc 2.42+`; Ubuntu 26.04, Mint 27 / Pop!_OS 26.04).
    UbuntuResolute2604,
    /// Ubuntu 26.10 (`Stonking` Stingray, `glibc 2.43+`).
    UbuntuStonking2610,
    /// Unrecognized or indeterminate base release.
    Unknown,
}

impl DebianBase {
    /// Stable lowercase slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Bookworm12 => "bookworm-12",
            Self::Trixie13 => "trixie-13",
            Self::Forky14 => "forky-14",
            Self::Sid => "sid",
            Self::UbuntuJammy2204 => "ubuntu-jammy-22.04",
            Self::UbuntuNoble2404 => "ubuntu-noble-24.04",
            Self::UbuntuInterim25xx => "ubuntu-interim-25",
            Self::UbuntuResolute2604 => "ubuntu-resolute-26.04",
            Self::UbuntuStonking2610 => "ubuntu-stonking-26.10",
            Self::Unknown => "unknown",
        }
    }

    /// True when this is a Debian 13 (Trixie), Testing (Forky), or Sid base (`glibc >= 2.41`).
    #[must_use]
    pub const fn is_trixie_or_newer_debian(self) -> bool {
        matches!(self, Self::Trixie13 | Self::Forky14 | Self::Sid)
    }

    /// True for Debian 12 Bookworm.
    #[must_use]
    pub const fn is_bookworm(self) -> bool {
        matches!(self, Self::Bookworm12)
    }

    /// True for Ubuntu base generations.
    #[must_use]
    pub const fn is_ubuntu_base(self) -> bool {
        matches!(
            self,
            Self::UbuntuJammy2204
                | Self::UbuntuNoble2404
                | Self::UbuntuInterim25xx
                | Self::UbuntuResolute2604
                | Self::UbuntuStonking2610
        )
    }

    /// True for bases meeting the CachyOS `GLIBC_2.38` floor (`Trixie+` or `Ubuntu 24.04+`).
    #[must_use]
    pub const fn supports_cachyos_glibc_floor(self) -> bool {
        matches!(
            self,
            Self::Trixie13
                | Self::Forky14
                | Self::Sid
                | Self::UbuntuNoble2404
                | Self::UbuntuInterim25xx
                | Self::UbuntuResolute2604
                | Self::UbuntuStonking2610
        )
    }
}

/// Active APT release track corroborated from enabled binary (`deb`) suites in `SourcesReport`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DebianTrack {
    Stable,
    Testing,
    Sid,
    TestingSidMixed,
    /// Mixing incompatible Debian suites (e.g. Stable + Testing/Sid binary `deb` entries).
    FrankenMixed,
    UbuntuLts,
    UbuntuInterim,
    /// Mixing Debian & Ubuntu archives or mismatched Ubuntu codenames.
    UbuntuFrankenMixed,
    Unknown,
}

impl DebianTrack {
    /// Stable lowercase slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Testing => "testing",
            Self::Sid => "sid",
            Self::TestingSidMixed => "testing-sid-mixed",
            Self::FrankenMixed => "franken-mixed",
            Self::UbuntuLts => "ubuntu-lts",
            Self::UbuntuInterim => "ubuntu-interim",
            Self::UbuntuFrankenMixed => "ubuntu-franken-mixed",
            Self::Unknown => "unknown",
        }
    }

    /// True when APT sources mix incompatible archive generations.
    #[must_use]
    pub const fn is_franken_mixed(self) -> bool {
        matches!(self, Self::FrankenMixed | Self::UbuntuFrankenMixed)
    }
}

/// Live PID 1 init system detected via `/run/systemd/system`, `/run/openrc`, `/run/runit`, and
/// `/proc/1/comm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InitKind {
    Systemd,
    SysVinit,
    OpenRc,
    Runit,
    Other,
}

impl InitKind {
    /// True only when `systemd` is the active PID 1 init system.
    #[must_use]
    pub const fn is_systemd(self) -> bool {
        matches!(self, Self::Systemd)
    }

    /// Stable lowercase slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::SysVinit => "sysvinit",
            Self::OpenRc => "openrc",
            Self::Runit => "runit",
            Self::Other => "other",
        }
    }
}

/// Tooling that owns primary APT repository files and `/etc/apt/preferences.d/` pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RepoGovernance {
    DebianNative,
    MxRepoManager,
    MintSources,
    UbuntuNative,
    PopOsSources,
    DerivativeOther,
}

impl RepoGovernance {
    /// Stable lowercase slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::DebianNative => "debian-native",
            Self::MxRepoManager => "mx-repo-manager",
            Self::MintSources => "mint-sources",
            Self::UbuntuNative => "ubuntu-native",
            Self::PopOsSources => "pop-os-sources",
            Self::DerivativeOther => "derivative-other",
        }
    }
}

/// Bootloader ownership model on the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootGovernance {
    /// Standard Debian GRUB or Norse-deployed Limine / systemd-boot / rEFInd.
    DebianGrubOrNorse,
    /// MX Linux `mx-boot-options` / `mx-boot-repair`.
    MxBootTools,
    /// Pop!_OS `kernelstub` + `/boot/efi/EFI/Pop_OS-*` + `/recovery` (HARD LOCK!).
    PopOsKernelstub,
    /// Canonical `EFI/ubuntu/shimx64.efi` GRUB.
    UbuntuCanonicalShim,
    /// Unknown or legacy BIOS boot governance.
    UnknownOrLegacyBios,
}

impl BootGovernance {
    /// Stable lowercase slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::DebianGrubOrNorse => "debian-grub-or-norse",
            Self::MxBootTools => "mx-boot-tools",
            Self::PopOsKernelstub => "pop-os-kernelstub",
            Self::UbuntuCanonicalShim => "ubuntu-canonical-shim",
            Self::UnknownOrLegacyBios => "unknown-or-legacy-bios",
        }
    }
}

/// Parsed `(major, minor)` `glibc` symbol version (e.g., `GLIBC_2.41` -> `GlibcVersion { major: 2, minor: 41 }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GlibcVersion {
    pub major: u16,
    pub minor: u16,
}

impl GlibcVersion {
    /// Constructs a new `GlibcVersion`.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Parses a symbol version tag like `"GLIBC_2.41"` or `"GLIBC_2.38.1"` into `(major, minor)`.
    /// Ignores `"GLIBC_PRIVATE"` and `"GLIBC_ABI_*"`.
    #[must_use]
    pub fn parse_tag(tag: &str) -> Option<Self> {
        let rest = tag.strip_prefix("GLIBC_")?;
        let mut parts = rest.split('.');
        let major_s = parts.next()?;
        let minor_s = parts.next()?;
        if major_s.is_empty()
            || minor_s.is_empty()
            || !major_s.bytes().all(|b| b.is_ascii_digit())
            || !minor_s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let major = major_s.parse::<u16>().ok()?;
        let minor = minor_s.parse::<u16>().ok()?;
        Some(Self { major, minor })
    }
}

impl fmt::Display for GlibcVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Exact host ELF ABI capabilities parsed directly from `<sysroot>/.../libc.so.6`
/// `SHT_GNU_VERDEF` (`0x6fff_fffd`) sections without executing any binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostElfAbi {
    pub max_glibc_amd64: Option<GlibcVersion>,
    pub max_glibc_i386: Option<GlibcVersion>,
    pub exported_glibcxx_tags: BTreeSet<String>,
    pub cpu_level: Option<CpuLevel>,
}

/// Complete, immutable snapshot of host OS identity, governance, overlays, and ELF ABI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistroProfile {
    pub kind: DistroKind,
    pub base: DebianBase,
    pub track: DebianTrack,
    pub init: InitKind,
    pub repo_governance: RepoGovernance,
    pub boot_governance: BootGovernance,
    pub mx_dual_init_installed: bool,
    pub mx_ahs_enabled: bool,
    pub backports_enabled: bool,
    pub kernel_has_sched_ext: bool,
    pub efi_booted: bool,
    pub nvidia_gpu_present: bool,
    pub cachyos_nvidia_master_installed: bool,
    pub system76_scheduler_present: bool,
    pub unattended_upgrades_installed: bool,
    pub abi: HostElfAbi,
    pub pretty_name: String,
    /// Lowercase 64-char SHA-256 hex digest over structural profile fields.
    pub profile_digest: String,
}

impl DistroProfile {
    /// Detects the host [`DistroProfile`] from `root` (including inspecting APT sources under `root`).
    #[must_use]
    pub fn detect(root: &SysRoot) -> Self {
        let report = sources::inspect(root);
        Self::detect_with_sources(root, Some(&report))
    }

    /// Detects the host [`DistroProfile`] from `root` using an optional pre-inspected [`SourcesReport`].
    #[must_use]
    pub fn detect_with_sources(root: &SysRoot, sources_report: Option<&SourcesReport>) -> Self {
        let os_release = read_os_release(root);
        let mx_version = read_bounded_text(&root.path("/etc/mx-version"), MAX_IDENTITY_BYTES);
        let antix_version = read_bounded_text(&root.path("/etc/antix-version"), MAX_IDENTITY_BYTES);
        let mint_info = read_bounded_text(&root.path("/etc/linuxmint/info"), MAX_IDENTITY_BYTES);
        let devuan_version =
            read_bounded_text(&root.path("/etc/devuan_version"), MAX_IDENTITY_BYTES);
        let pop_os_release =
            read_bounded_text(&root.path("/etc/pop-os/os-release"), MAX_IDENTITY_BYTES);
        let kernelstub_exists = root.path("/etc/kernelstub/configuration").is_file();
        let debian_version =
            read_bounded_text(&root.path("/etc/debian_version"), MAX_IDENTITY_BYTES);

        let dpkg_status =
            read_bounded_text(&root.path("/var/lib/dpkg/status"), MAX_DPKG_STATUS_BYTES)
                .unwrap_or_default();
        let installed_pkgs = parse_installed_dpkg_names(&dpkg_status);

        let id = os_release
            .get("ID")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let id_like = os_release
            .get("ID_LIKE")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let version_id = os_release
            .get("VERSION_ID")
            .map(String::as_str)
            .unwrap_or("");
        let version_codename = os_release
            .get("VERSION_CODENAME")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let ubuntu_codename = os_release
            .get("UBUNTU_CODENAME")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let debian_codename = os_release
            .get("DEBIAN_CODENAME")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        // Precedence rules preventing cross-distro misidentification:
        // 1. MX Linux (`/etc/mx-version` or `ID=mx`) BEFORE `ID=debian` (MX spins often ship `ID=debian`).
        // 2. Pop!_OS (`ID=pop` or `/etc/pop-os/os-release` or `/etc/kernelstub/configuration`).
        // 3. LMDE vs Ubuntu-based Linux Mint (`ID=linuxmint` or `/etc/linuxmint/info`).
        // 4. Devuan (`ID=devuan` or `/etc/devuan_version`).
        // 5. antiX (`/etc/antix-version` without `/etc/mx-version`).
        // 6. Sparky, Kali, Zorin.
        // 7. Ubuntu & official flavors (checked via `ID` or installed desktop metapackages).
        // 8. Pure Debian (`ID=debian` with zero derivative markers).
        // 9. Fallback: `UnknownDebianLike`.
        let kind = if mx_version.is_some() || id == "mx" {
            DistroKind::MxLinux
        } else if id == "pop" || pop_os_release.is_some() || kernelstub_exists {
            DistroKind::PopOs
        } else if id == "linuxmint" || mint_info.is_some() {
            classify_mint_kind(&ubuntu_codename, &debian_codename, mint_info.as_deref(), sources_report)
        } else if id == "devuan" || devuan_version.is_some() {
            DistroKind::Devuan
        } else if antix_version.is_some() || id == "antix" {
            DistroKind::AntiX
        } else if id == "sparky" {
            DistroKind::Sparky
        } else if id == "kali" {
            DistroKind::Kali
        } else if id == "zorin" {
            DistroKind::Zorin
        } else if let Some(flavor) = detect_ubuntu_flavor(root, &id, &id_like, &installed_pkgs) {
            flavor
        } else if id == "debian" {
            DistroKind::Debian
        } else {
            DistroKind::UnknownDebianLike
        };

        let init = detect_init_kind(root);

        let mx_dual_init_installed = matches!(kind, DistroKind::MxLinux)
            && (root.path("/sbin/init").exists() || root.path("/usr/sbin/init").exists())
            && (root.path("/lib/systemd/systemd").exists()
                || root.path("/usr/lib/systemd/systemd").exists());

        let (base, track, mx_ahs_enabled, backports_enabled) = detect_base_and_track(
            kind,
            &version_codename,
            &ubuntu_codename,
            &debian_codename,
            version_id,
            debian_version.as_deref(),
            mx_version.as_deref(),
            mint_info.as_deref(),
            sources_report,
        );

        let repo_governance = detect_repo_governance(kind, root);
        let boot_governance = detect_boot_governance(kind, kernelstub_exists, root);

        let efi_booted = root.path("/sys/firmware/efi").is_dir();
        let kernel_has_sched_ext = root.path("/sys/kernel/sched_ext").is_dir();
        let nvidia_gpu_present = nvidia::probe_hardware(root).pci_gpu_present;
        let cachyos_nvidia_master_installed =
            installed_pkgs.contains("cachyos-nvidia-userspace-norse");
        let system76_scheduler_present = installed_pkgs.contains("system76-scheduler")
            || root.path("/usr/bin/system76-scheduler").is_file();
        let unattended_upgrades_installed = installed_pkgs.contains("unattended-upgrades");

        let abi = HostElfAbi {
            max_glibc_amd64: detect_host_glibc_version(root),
            max_glibc_i386: detect_host_glibc_i386_version(root),
            exported_glibcxx_tags: BTreeSet::new(),
            cpu_level: cachyos::detect_cpu_level(root).ok(),
        };

        let pretty_name = os_release
            .get("PRETTY_NAME")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| kind.display_name().to_owned());

        let mut profile = Self {
            kind,
            base,
            track,
            init,
            repo_governance,
            boot_governance,
            mx_dual_init_installed,
            mx_ahs_enabled,
            backports_enabled,
            kernel_has_sched_ext,
            efi_booted,
            nvidia_gpu_present,
            cachyos_nvidia_master_installed,
            system76_scheduler_present,
            unattended_upgrades_installed,
            abi,
            pretty_name,
            profile_digest: String::new(),
        };
        profile.recompute_digest();
        profile
    }

    /// Recomputes [`Self::profile_digest`] deterministically over the structural profile fields.
    pub fn recompute_digest(&mut self) {
        let mut payload = String::with_capacity(256);
        payload.push_str("debian-update:distro-profile:v1\n");
        payload.push_str(self.kind.slug());
        payload.push('\n');
        payload.push_str(self.base.slug());
        payload.push('\n');
        payload.push_str(self.track.slug());
        payload.push('\n');
        payload.push_str(self.init.slug());
        payload.push('\n');
        payload.push_str(self.repo_governance.slug());
        payload.push('\n');
        payload.push_str(self.boot_governance.slug());
        payload.push('\n');
        payload.push_str(if self.efi_booted { "efi=1\n" } else { "efi=0\n" });
        payload.push_str(if self.nvidia_gpu_present {
            "nv=1\n"
        } else {
            "nv=0\n"
        });
        payload.push_str(if self.cachyos_nvidia_master_installed {
            "cachyos_nv=1\n"
        } else {
            "cachyos_nv=0\n"
        });
        if let Some(v) = self.abi.max_glibc_amd64 {
            payload.push_str(&format!("glibc64={v}\n"));
        }
        if let Some(v) = self.abi.max_glibc_i386 {
            payload.push_str(&format!("glibc32={v}\n"));
        }
        self.profile_digest = debbuild::sha256_bytes(payload.as_bytes());
    }
}

/// Detects the active PID 1 init system from [`SysRoot`].
#[must_use]
pub fn detect_init_kind(root: &SysRoot) -> InitKind {
    if root.path("/run/systemd/system").is_dir() {
        return InitKind::Systemd;
    }
    if root.path("/run/openrc").is_dir() {
        return InitKind::OpenRc;
    }
    if root.path("/run/runit").is_dir() {
        return InitKind::Runit;
    }
    if let Some(comm) = read_bounded_text(&root.path("/proc/1/comm"), 256) {
        let c = comm.trim().to_ascii_lowercase();
        if c == "systemd" {
            return InitKind::Systemd;
        }
        if c == "init" || c == "sysvinit" {
            return InitKind::SysVinit;
        }
        if c == "openrc-init" || c == "openrc" {
            return InitKind::OpenRc;
        }
        if c == "runit" || c == "runit-init" {
            return InitKind::Runit;
        }
    }
    // Check SysVinit markers when `/proc/1/comm` is unavailable (e.g. minimal chroot/fixture).
    if root.path("/etc/inittab").is_file() && !root.path("/run/systemd/system").is_dir() {
        return InitKind::SysVinit;
    }
    InitKind::Other
}

/// Returns `true` when `root` should use systemd service commands.
///
/// On a real host (`root.base() == "/"`), this is strictly identical to
/// `detect_init_kind(root).is_systemd()`. On a synthetic test `SysRoot`, explicit non-systemd
/// markers (`SysVinit`, `OpenRc`, `Runit`) return `false`, while legacy bare `TempDir` test roots
/// with no init markers default to `true`.
#[must_use]
pub fn effective_systemd(root: &SysRoot) -> bool {
    match detect_init_kind(root) {
        InitKind::Systemd => true,
        InitKind::SysVinit | InitKind::OpenRc | InitKind::Runit => false,
        InitKind::Other => root.base() != Path::new("/"),
    }
}

/// Returns `true` when `root` contains at least one OS identity or governance marker file
/// (`/etc/os-release`, `/usr/lib/os-release`, `/etc/mx-version`, `/etc/antix-version`,
/// `/etc/linuxmint/info`, `/etc/devuan_version`, `/etc/pop-os/os-release`, or
/// `/etc/kernelstub/configuration`).
#[must_use]
pub fn has_os_identity(root: &SysRoot) -> bool {
    [
        "/etc/os-release",
        "/usr/lib/os-release",
        "/etc/mx-version",
        "/etc/antix-version",
        "/etc/linuxmint/info",
        "/etc/devuan_version",
        "/etc/pop-os/os-release",
        "/etc/kernelstub/configuration",
    ]
    .iter()
    .any(|p| root.path(p).is_file())
}

/// Detects the host's maximum exported `GLIBC_*` symbol version by parsing `SHT_GNU_VERDEF`
/// (`0x6fff_fffd`) directly from `libc.so.6` under `root`.
#[must_use]
pub fn detect_host_glibc_version(root: &SysRoot) -> Option<GlibcVersion> {
    detect_glibc_from_candidates(root, &HOST_LIBC64_PATHS)
}

/// Detects the host's 32-bit (`i386`) maximum exported `GLIBC_*` symbol version from
/// `/usr/lib/i386-linux-gnu/libc.so.6` or `/lib/i386-linux-gnu/libc.so.6`.
#[must_use]
pub fn detect_host_glibc_i386_version(root: &SysRoot) -> Option<GlibcVersion> {
    detect_glibc_from_candidates(root, &HOST_LIBC32_PATHS)
}

fn detect_glibc_from_candidates(root: &SysRoot, candidates: &[&str]) -> Option<GlibcVersion> {
    for rel in candidates {
        let path = root.path(rel);
        let Ok(mut file) = File::open(&path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        if let Ok(tags) = parse_elf_verdef_from_reader(&mut file)
            && let Some(max) = max_glibc_from_tags(&tags)
        {
            return Some(max);
        }
    }
    None
}

/// Returns the highest `GLIBC_<major>.<minor>` version present in `tags`.
#[must_use]
pub fn max_glibc_from_tags(tags: &[String]) -> Option<GlibcVersion> {
    tags.iter().filter_map(|t| GlibcVersion::parse_tag(t)).max()
}

/// Parses all exported symbol version definition tags from `SHT_GNU_VERDEF` (`0x6fff_fffd`)
/// in an in-memory ELF64 or ELF32 little-endian binary.
pub fn parse_elf_verdef_tags(bytes: &[u8]) -> Result<Vec<String>, String> {
    let mut cursor = Cursor::new(bytes);
    parse_elf_verdef_from_reader(&mut cursor)
}

/// Convenience helper returning the highest `GLIBC_<major>.<minor>` defined in an ELF binary.
pub fn parse_elf_max_glibc(bytes: &[u8]) -> Result<Option<GlibcVersion>, String> {
    let tags = parse_elf_verdef_tags(bytes)?;
    Ok(max_glibc_from_tags(&tags))
}

#[derive(Clone, Copy, Debug)]
struct ElfSecHdr {
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
}

/// Pure-Rust streaming ELF64 / ELF32 `SHT_GNU_VERDEF` (`0x6fff_fffd`) parser.
///
/// Reads ONLY the ELF header, section header table, `.gnu.version_d`, and linked `.dynstr`
/// section, with strict bounds and cycle limits so malformed binaries fail safely without OOM
/// or infinite loops.
pub fn parse_elf_verdef_from_reader<R: Read + Seek>(reader: &mut R) -> Result<Vec<String>, String> {
    let file_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("failed to determine ELF length: {e}"))?;
    if file_len < 52 {
        return Err("file too small to be an ELF header".to_owned());
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("failed to seek ELF header: {e}"))?;

    let mut hdr = [0u8; 64];
    let hdr_to_read = usize::try_from(file_len.min(64)).unwrap_or(64);
    reader
        .read_exact(&mut hdr[..hdr_to_read])
        .map_err(|e| format!("failed to read ELF header: {e}"))?;

    if &hdr[0..4] != b"\x7fELF" {
        return Err("missing ELF magic".to_owned());
    }
    let ei_class = hdr[4];
    let ei_data = hdr[5];
    if ei_data != 1 {
        return Err(format!("unsupported ELF endianness class {ei_data} (expected little-endian)"));
    }

    let (e_shoff, e_shentsize, e_shnum, min_shentsize) = match ei_class {
        1 => {
            // ELF32
            let shoff = u64::from(read_u32_le(&hdr, 32)?);
            let shentsize = usize::from(read_u16_le(&hdr, 46)?);
            let shnum = usize::from(read_u16_le(&hdr, 48)?);
            (shoff, shentsize, shnum, 40usize)
        }
        2 => {
            // ELF64
            if hdr_to_read < 64 {
                return Err("truncated ELF64 header".to_owned());
            }
            let shoff = read_u64_le(&hdr, 40)?;
            let shentsize = usize::from(read_u16_le(&hdr, 58)?);
            let shnum = usize::from(read_u16_le(&hdr, 60)?);
            (shoff, shentsize, shnum, 64usize)
        }
        other => {
            return Err(format!("unsupported ELF class {other}"));
        }
    };

    if e_shoff == 0 || e_shnum == 0 {
        return Ok(Vec::new());
    }
    if e_shentsize < min_shentsize {
        return Err(format!("invalid ELF section header size {e_shentsize}"));
    }
    if e_shnum > MAX_ELF_SHNUM {
        return Err(format!("ELF section count {e_shnum} exceeds limit {MAX_ELF_SHNUM}"));
    }

    let sh_table_bytes = e_shentsize
        .checked_mul(e_shnum)
        .ok_or_else(|| "ELF section table size overflow".to_owned())?;
    if sh_table_bytes > MAX_ELF_SECTION_BYTES {
        return Err("ELF section header table exceeds size limit".to_owned());
    }
    let sh_table_end = e_shoff
        .checked_add(u64::try_from(sh_table_bytes).unwrap_or(u64::MAX))
        .ok_or_else(|| "ELF section header table offset overflow".to_owned())?;
    if sh_table_end > file_len {
        return Err("ELF section header table extends past EOF".to_owned());
    }

    let sh_raw = read_slice_at(reader, e_shoff, sh_table_bytes)?;
    let mut sections = Vec::with_capacity(e_shnum);
    for idx in 0..e_shnum {
        let base = idx * e_shentsize;
        let sec = if ei_class == 2 {
            ElfSecHdr {
                sh_type: read_u32_le(&sh_raw, base + 4)?,
                sh_offset: read_u64_le(&sh_raw, base + 24)?,
                sh_size: read_u64_le(&sh_raw, base + 32)?,
                sh_link: read_u32_le(&sh_raw, base + 40)?,
                sh_info: read_u32_le(&sh_raw, base + 44)?,
            }
        } else {
            ElfSecHdr {
                sh_type: read_u32_le(&sh_raw, base + 4)?,
                sh_offset: u64::from(read_u32_le(&sh_raw, base + 16)?),
                sh_size: u64::from(read_u32_le(&sh_raw, base + 20)?),
                sh_link: read_u32_le(&sh_raw, base + 24)?,
                sh_info: read_u32_le(&sh_raw, base + 28)?,
            }
        };
        sections.push(sec);
    }

    let mut tags = Vec::new();
    let mut seen = BTreeSet::new();

    for sec in &sections {
        if sec.sh_type != SHT_GNU_VERDEF {
            continue;
        }
        let link_idx = usize::try_from(sec.sh_link)
            .map_err(|_| "ELF SHT_GNU_VERDEF sh_link overflow".to_owned())?;
        let strtab_hdr = sections
            .get(link_idx)
            .ok_or_else(|| "ELF SHT_GNU_VERDEF sh_link out of bounds".to_owned())?;

        let vd_size = validate_section_bounds(sec, file_len, ".gnu.version_d")?;
        let str_size = validate_section_bounds(strtab_hdr, file_len, ".dynstr")?;

        let vd_bytes = read_slice_at(reader, sec.sh_offset, vd_size)?;
        let strtab = read_slice_at(reader, strtab_hdr.sh_offset, str_size)?;

        // Elf32_Verdef and Elf64_Verdef share the exact 20-byte structure:
        //   0: vd_version (u16)
        //   2: vd_flags   (u16)
        //   4: vd_ndx     (u16)
        //   6: vd_cnt     (u16)
        //   8: vd_hash    (u32)
        //  12: vd_aux     (u32)
        //  16: vd_next    (u32)
        let entry_cap = usize::try_from(sec.sh_info)
            .unwrap_or(MAX_VERDEF_WALK)
            .min(MAX_VERDEF_WALK);
        let mut vd_off = 0usize;
        let mut walked = 0usize;

        while walked < entry_cap && vd_off < vd_bytes.len() {
            walked += 1;
            if vd_off
                .checked_add(20)
                .is_none_or(|end| end > vd_bytes.len())
            {
                return Err("truncated Elf_Verdef record".to_owned());
            }
            let vd_version = read_u16_le(&vd_bytes, vd_off)?;
            if vd_version != 1 {
                return Err(format!("unsupported Elf_Verdef version {vd_version}"));
            }
            let vd_cnt = usize::from(read_u16_le(&vd_bytes, vd_off + 6)?).min(MAX_VERDEF_WALK);
            let vd_aux = usize::try_from(read_u32_le(&vd_bytes, vd_off + 12)?)
                .map_err(|_| "vd_aux overflow".to_owned())?;
            let vd_next = usize::try_from(read_u32_le(&vd_bytes, vd_off + 16)?)
                .map_err(|_| "vd_next overflow".to_owned())?;

            let mut aux_off = vd_off
                .checked_add(vd_aux)
                .ok_or_else(|| "Elf_Verdaux offset overflow".to_owned())?;
            for _ in 0..vd_cnt {
                if aux_off
                    .checked_add(8)
                    .is_none_or(|end| end > vd_bytes.len())
                {
                    return Err("truncated Elf_Verdaux record".to_owned());
                }
                let vda_name = usize::try_from(read_u32_le(&vd_bytes, aux_off)?)
                    .map_err(|_| "vda_name overflow".to_owned())?;
                let vda_next = usize::try_from(read_u32_le(&vd_bytes, aux_off + 4)?)
                    .map_err(|_| "vda_next overflow".to_owned())?;

                if let Some(tag) = read_cstr(&strtab, vda_name)
                    && !tag.is_empty()
                    && seen.insert(tag.clone())
                {
                    tags.push(tag);
                }

                if vda_next == 0 {
                    break;
                }
                aux_off = aux_off
                    .checked_add(vda_next)
                    .ok_or_else(|| "vda_next offset overflow".to_owned())?;
            }

            if vd_next == 0 {
                break;
            }
            vd_off = vd_off
                .checked_add(vd_next)
                .ok_or_else(|| "vd_next offset overflow".to_owned())?;
        }
    }

    Ok(tags)
}

fn validate_section_bounds(sec: &ElfSecHdr, file_len: u64, name: &str) -> Result<usize, String> {
    let size = usize::try_from(sec.sh_size)
        .map_err(|_| format!("ELF {name} section size overflow"))?;
    if size > MAX_ELF_SECTION_BYTES {
        return Err(format!("ELF {name} section exceeds size limit"));
    }
    let end = sec
        .sh_offset
        .checked_add(sec.sh_size)
        .ok_or_else(|| format!("ELF {name} section offset overflow"))?;
    if end > file_len {
        return Err(format!("ELF {name} section extends past EOF"));
    }
    Ok(size)
}

fn read_slice_at<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|e| format!("ELF seek failed: {e}"))?;
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("ELF read failed: {e}"))?;
    Ok(buf)
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, String> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| "unexpected EOF reading u16".to_owned())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, String> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| "unexpected EOF reading u32".to_owned())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, String> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| "unexpected EOF reading u64".to_owned())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_cstr(strtab: &[u8], off: usize) -> Option<String> {
    if off >= strtab.len() {
        return None;
    }
    let rest = &strtab[off..];
    let nul = rest.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&rest[..nul]).ok().map(str::to_owned)
}

// ---------------------------------------------------------------------------
// Internal identity & governance helpers
// ---------------------------------------------------------------------------

fn read_bounded_text(path: &Path, max_bytes: u64) -> Option<String> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn read_os_release(root: &SysRoot) -> BTreeMap<String, String> {
    let text = read_bounded_text(&root.path("/etc/os-release"), MAX_IDENTITY_BYTES)
        .or_else(|| read_bounded_text(&root.path("/usr/lib/os-release"), MAX_IDENTITY_BYTES))
        .unwrap_or_default();
    parse_kv_file(&text)
}

fn parse_kv_file(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }
        if !key.is_empty() {
            map.insert(key.to_owned(), val.to_owned());
        }
    }
    map
}

fn parse_installed_dpkg_names(status_text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut pkg: Option<String> = None;
    let mut installed = false;
    for line in status_text.lines() {
        if line.trim().is_empty() {
            if installed
                && let Some(name) = pkg.take()
            {
                out.insert(name);
            } else {
                pkg = None;
            }
            installed = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("Package:") {
            pkg = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("Status:") {
            installed = rest.trim() == "install ok installed";
        }
    }
    if installed && let Some(name) = pkg {
        out.insert(name);
    }
    out
}

fn classify_mint_kind(
    ubuntu_codename: &str,
    debian_codename: &str,
    mint_info: Option<&str>,
    sources_report: Option<&SourcesReport>,
) -> DistroKind {
    if !ubuntu_codename.is_empty() {
        return DistroKind::LinuxMint;
    }
    if !debian_codename.is_empty() {
        return DistroKind::Lmde;
    }
    if let Some(info) = mint_info {
        let kv = parse_kv_file(info);
        if let Some(edition) = kv.get("DESCRIPTION").or_else(|| kv.get("EDITION"))
            && edition.to_ascii_lowercase().contains("lmde")
        {
            return DistroKind::Lmde;
        }
        if let Some(codename) = kv.get("CODENAME") {
            let c = codename.to_ascii_lowercase();
            if matches!(c.as_str(), "faye" | "gigi" | "elsie") {
                return DistroKind::Lmde;
            }
        }
    }
    if let Some(rep) = sources_report {
        let has_ubuntu_uri = rep.entries.iter().any(|e| {
            e.enabled
                && e.has_deb()
                && e.uris
                    .iter()
                    .any(|u| u.to_ascii_lowercase().contains("ubuntu.com"))
        });
        if has_ubuntu_uri {
            return DistroKind::LinuxMint;
        }
        let has_debian_uri = rep.entries.iter().any(|e| {
            e.enabled
                && e.has_deb()
                && e.uris
                    .iter()
                    .any(|u| u.to_ascii_lowercase().contains("debian.org"))
        });
        if has_debian_uri {
            return DistroKind::Lmde;
        }
    }
    DistroKind::LinuxMint
}

fn detect_ubuntu_flavor(
    root: &SysRoot,
    id: &str,
    id_like: &str,
    installed: &BTreeSet<String>,
) -> Option<DistroKind> {
    match id {
        "kubuntu" => return Some(DistroKind::Kubuntu),
        "xubuntu" => return Some(DistroKind::Xubuntu),
        "lubuntu" => return Some(DistroKind::Lubuntu),
        "ubuntu-mate" => return Some(DistroKind::UbuntuMate),
        "ubuntu-budgie" => return Some(DistroKind::UbuntuBudgie),
        "ubuntustudio" => return Some(DistroKind::UbuntuStudio),
        "ubuntucinnamon" => return Some(DistroKind::UbuntuCinnamon),
        "ubuntu-unity" => return Some(DistroKind::UbuntuUnity),
        "ubuntukylin" => return Some(DistroKind::UbuntuKylin),
        "edubuntu" => return Some(DistroKind::Edubuntu),
        _ => {}
    }

    if id != "ubuntu" && !id_like.split_whitespace().any(|t| t == "ubuntu") {
        return None;
    }

    // Official Ubuntu flavors ship `ID=ubuntu` in `/etc/os-release`; disambiguate cleanly via
    // installed flavor desktop metapackages in `/var/lib/dpkg/status`, falling back to persistent
    // flavor settings/wallpaper packages when the top-level metapackage was removed.
    const FLAVOR_METAPACKAGES: &[(&str, DistroKind)] = &[
        ("kubuntu-desktop", DistroKind::Kubuntu),
        ("xubuntu-desktop", DistroKind::Xubuntu),
        ("lubuntu-desktop", DistroKind::Lubuntu),
        ("ubuntu-mate-desktop", DistroKind::UbuntuMate),
        ("ubuntu-budgie-desktop", DistroKind::UbuntuBudgie),
        ("ubuntustudio-desktop", DistroKind::UbuntuStudio),
        ("ubuntucinnamon-desktop", DistroKind::UbuntuCinnamon),
        ("ubuntu-unity-desktop", DistroKind::UbuntuUnity),
        ("ubuntukylin-desktop", DistroKind::UbuntuKylin),
        ("edubuntu-desktop", DistroKind::Edubuntu),
        ("kubuntu-settings-desktop", DistroKind::Kubuntu),
        ("kubuntu-wallpapers", DistroKind::Kubuntu),
        ("kubuntu-wallpapers-default", DistroKind::Kubuntu),
        ("plymouth-theme-kubuntu-logo", DistroKind::Kubuntu),
        ("xubuntu-default-settings", DistroKind::Xubuntu),
        ("lubuntu-default-settings", DistroKind::Lubuntu),
        ("ubuntu-mate-default-settings", DistroKind::UbuntuMate),
    ];

    for &(pkg, kind) in FLAVOR_METAPACKAGES {
        if installed.contains(pkg) {
            return Some(kind);
        }
    }

    if root.path("/usr/share/kubuntu-default-settings").is_dir() {
        return Some(DistroKind::Kubuntu);
    }

    if id == "ubuntu" {
        Some(DistroKind::Ubuntu)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn detect_base_and_track(
    kind: DistroKind,
    version_codename: &str,
    ubuntu_codename: &str,
    debian_codename: &str,
    version_id: &str,
    debian_version: Option<&str>,
    mx_version: Option<&str>,
    mint_info: Option<&str>,
    sources_report: Option<&SourcesReport>,
) -> (DebianBase, DebianTrack, bool, bool) {
    let mut mx_ahs_enabled = false;
    let mut backports_enabled = false;
    let mut saw_debian_stable = false;
    let mut saw_debian_trixie = false;
    let mut saw_debian_bookworm = false;
    let mut saw_debian_testing = false;
    let mut saw_debian_sid = false;
    let mut saw_ubuntu_codenames: BTreeSet<String> = BTreeSet::new();
    let mut saw_debian_uri = false;
    let mut saw_ubuntu_uri = false;

    if let Some(mx) = mx_version
        && mx.to_ascii_lowercase().contains("ahs")
    {
        mx_ahs_enabled = true;
    }

    if let Some(rep) = sources_report {
        for entry in &rep.entries {
            if !entry.enabled || !entry.has_deb() {
                continue;
            }
            let is_debian_archive = crate::sources::is_debian_archive_entry(entry);
            let is_debian_os_or_deriv =
                crate::sources::is_debian_os_or_derivative_archive_entry(entry);
            let is_ubuntu_archive = crate::sources::is_ubuntu_archive_entry(entry);
            if is_debian_archive {
                saw_debian_uri = true;
            }
            if is_ubuntu_archive {
                saw_ubuntu_uri = true;
            }
            for uri in &entry.uris {
                let u = uri.to_ascii_lowercase();
                if u.contains("/ahs")
                    || (u.contains("mx/repo") && entry.components.iter().any(|c| c == "ahs"))
                {
                    mx_ahs_enabled = true;
                }
            }
            for comp in &entry.components {
                if comp.eq_ignore_ascii_case("ahs") {
                    mx_ahs_enabled = true;
                }
            }
            for suite in &entry.suites {
                let s = suite.to_ascii_lowercase();
                if is_debian_os_or_deriv && s.contains("backports") {
                    backports_enabled = true;
                }
                let root_suite = s.split(['-', '/']).next().unwrap_or(s.as_str());
                if is_debian_os_or_deriv {
                    match root_suite {
                        "bookworm" | "daedalus" => {
                            saw_debian_stable = true;
                            saw_debian_bookworm = true;
                        }
                        "trixie" | "excalibur" | "stable" => {
                            saw_debian_stable = true;
                            saw_debian_trixie = true;
                        }
                        "forky" | "testing" => {
                            saw_debian_testing = true;
                        }
                        "sid" | "unstable" | "ceres" => {
                            saw_debian_sid = true;
                        }
                        _ => {}
                    }
                }
                if is_ubuntu_archive
                    && matches!(
                        root_suite,
                        "jammy"
                            | "noble"
                            | "oracular"
                            | "plucky"
                            | "questing"
                            | "resolute"
                            | "stonking"
                    )
                {
                    saw_ubuntu_codenames.insert(root_suite.to_owned());
                }
            }
        }
    }

    if kind.is_ubuntu_family() {
        let codename = if !ubuntu_codename.is_empty() {
            ubuntu_codename
        } else {
            version_codename
        };
        let base = match codename {
            "jammy" => DebianBase::UbuntuJammy2204,
            "noble" => DebianBase::UbuntuNoble2404,
            "oracular" | "plucky" | "questing" => DebianBase::UbuntuInterim25xx,
            "resolute" => DebianBase::UbuntuResolute2604,
            "stonking" => DebianBase::UbuntuStonking2610,
            _ => match version_id {
                "22.04" => DebianBase::UbuntuJammy2204,
                "24.04" => DebianBase::UbuntuNoble2404,
                "25.04" | "25.10" => DebianBase::UbuntuInterim25xx,
                "26.04" => DebianBase::UbuntuResolute2604,
                "26.10" => DebianBase::UbuntuStonking2610,
                _ => {
                    if saw_ubuntu_codenames.contains("stonking") {
                        DebianBase::UbuntuStonking2610
                    } else if saw_ubuntu_codenames.contains("resolute") {
                        DebianBase::UbuntuResolute2604
                    } else if saw_ubuntu_codenames.contains("noble") {
                        DebianBase::UbuntuNoble2404
                    } else if saw_ubuntu_codenames.contains("jammy") {
                        DebianBase::UbuntuJammy2204
                    } else if saw_ubuntu_codenames.iter().any(|c| {
                        matches!(c.as_str(), "oracular" | "plucky" | "questing")
                    }) {
                        DebianBase::UbuntuInterim25xx
                    } else {
                        DebianBase::Unknown
                    }
                }
            },
        };
        let track = if saw_debian_uri || saw_ubuntu_codenames.len() > 1 {
            DebianTrack::UbuntuFrankenMixed
        } else if matches!(
            base,
            DebianBase::UbuntuInterim25xx | DebianBase::UbuntuStonking2610
        ) {
            DebianTrack::UbuntuInterim
        } else if matches!(
            base,
            DebianBase::UbuntuJammy2204 | DebianBase::UbuntuNoble2404 | DebianBase::UbuntuResolute2604
        ) {
            DebianTrack::UbuntuLts
        } else {
            DebianTrack::Unknown
        };
        return (base, track, mx_ahs_enabled, backports_enabled);
    }

    // Debian & Debian derivatives
    let track = if saw_ubuntu_uri && !kind.is_ubuntu_family() {
        DebianTrack::FrankenMixed
    } else if saw_debian_stable && (saw_debian_testing || saw_debian_sid) {
        DebianTrack::FrankenMixed
    } else if saw_debian_testing && saw_debian_sid {
        DebianTrack::TestingSidMixed
    } else if saw_debian_sid {
        DebianTrack::Sid
    } else if saw_debian_testing {
        DebianTrack::Testing
    } else if saw_debian_stable {
        DebianTrack::Stable
    } else {
        // Infer from os-release / debian_version when SourcesReport had no Debian suites.
        let codename = if !debian_codename.is_empty() {
            debian_codename
        } else {
            version_codename
        };
        match codename {
            "sid" | "unstable" | "ceres" => DebianTrack::Sid,
            "forky" | "testing" => DebianTrack::Testing,
            "trixie" | "bookworm" | "excalibur" | "daedalus" => DebianTrack::Stable,
            _ => {
                if let Some(dv) = debian_version {
                    let t = dv.trim().to_ascii_lowercase();
                    if t.contains("sid") {
                        DebianTrack::Sid
                    } else if t.starts_with("13") || t.starts_with("12") {
                        DebianTrack::Stable
                    } else {
                        DebianTrack::Unknown
                    }
                } else {
                    DebianTrack::Unknown
                }
            }
        }
    };

    let codename = if !debian_codename.is_empty() {
        debian_codename
    } else {
        version_codename
    };

    let base = if saw_debian_sid && !saw_debian_stable && !saw_debian_testing {
        DebianBase::Sid
    } else if saw_debian_testing && !saw_debian_stable {
        DebianBase::Forky14
    } else if saw_debian_trixie {
        DebianBase::Trixie13
    } else if saw_debian_bookworm {
        DebianBase::Bookworm12
    } else {
        match codename {
            "bookworm" | "daedalus" => DebianBase::Bookworm12,
            "trixie" | "excalibur" => DebianBase::Trixie13,
            "forky" => DebianBase::Forky14,
            "sid" | "unstable" | "ceres" => DebianBase::Sid,
            _ => {
                if let Some(info) = mint_info {
                    let kv = parse_kv_file(info);
                    match kv.get("RELEASE").map(String::as_str) {
                        Some("6") => DebianBase::Bookworm12,
                        Some("7") => DebianBase::Trixie13,
                        _ => infer_debian_base_from_version(version_id, debian_version, mx_version),
                    }
                } else {
                    infer_debian_base_from_version(version_id, debian_version, mx_version)
                }
            }
        }
    };

    (base, track, mx_ahs_enabled, backports_enabled)
}

fn infer_debian_base_from_version(
    version_id: &str,
    debian_version: Option<&str>,
    mx_version: Option<&str>,
) -> DebianBase {
    if let Some(mx) = mx_version {
        let lower = mx.to_ascii_lowercase();
        if lower.contains("mx-25") || lower.contains("mx 25") {
            return DebianBase::Trixie13;
        }
        if lower.contains("mx-23") || lower.contains("mx 23") {
            return DebianBase::Bookworm12;
        }
    }
    match version_id {
        "12" => return DebianBase::Bookworm12,
        "13" => return DebianBase::Trixie13,
        "14" => return DebianBase::Forky14,
        _ => {}
    }
    if let Some(dv) = debian_version {
        let t = dv.trim().to_ascii_lowercase();
        if t.starts_with("12") || t.contains("bookworm") {
            return DebianBase::Bookworm12;
        }
        if t.starts_with("13") || t.contains("trixie") {
            return DebianBase::Trixie13;
        }
        if t.contains("forky/sid") || t.contains("sid") {
            return DebianBase::Sid;
        }
    }
    DebianBase::Unknown
}

fn detect_repo_governance(kind: DistroKind, root: &SysRoot) -> RepoGovernance {
    match kind {
        DistroKind::Debian => RepoGovernance::DebianNative,
        DistroKind::MxLinux => RepoGovernance::MxRepoManager,
        DistroKind::Lmde | DistroKind::LinuxMint => RepoGovernance::MintSources,
        DistroKind::PopOs => RepoGovernance::PopOsSources,
        k if k.is_ubuntu_official() || matches!(k, DistroKind::Zorin) => {
            RepoGovernance::UbuntuNative
        }
        _ => {
            if root.path("/etc/apt/sources.list.d/mx.list").is_file() {
                RepoGovernance::MxRepoManager
            } else if root
                .path("/etc/apt/sources.list.d/official-package-repositories.list")
                .is_file()
            {
                RepoGovernance::MintSources
            } else if root.path("/etc/apt/sources.list.d/system.sources").is_file() {
                RepoGovernance::PopOsSources
            } else if root.path("/etc/apt/sources.list.d/ubuntu.sources").is_file() {
                RepoGovernance::UbuntuNative
            } else {
                RepoGovernance::DerivativeOther
            }
        }
    }
}

fn detect_boot_governance(
    kind: DistroKind,
    kernelstub_exists: bool,
    root: &SysRoot,
) -> BootGovernance {
    if matches!(kind, DistroKind::PopOs)
        || kernelstub_exists
        || has_popos_esp_dir(root)
    {
        return BootGovernance::PopOsKernelstub;
    }
    if matches!(kind, DistroKind::MxLinux) {
        return BootGovernance::MxBootTools;
    }
    if kind.is_ubuntu_family() {
        return BootGovernance::UbuntuCanonicalShim;
    }
    if matches!(
        kind,
        DistroKind::Debian
            | DistroKind::Lmde
            | DistroKind::Devuan
            | DistroKind::Sparky
            | DistroKind::Kali
            | DistroKind::AntiX
    ) {
        return BootGovernance::DebianGrubOrNorse;
    }
    BootGovernance::UnknownOrLegacyBios
}

fn has_popos_esp_dir(root: &SysRoot) -> bool {
    for esp in ["/boot/efi/EFI", "/efi/EFI"] {
        let dir = root.path(esp);
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && name.starts_with("Pop_OS")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Builds a synthetic minimal valid ELF64 little-endian shared library containing an
/// `SHT_GNU_VERDEF` (`0x6fff_fffd`) section exporting the supplied version tags (e.g.
/// `["libc.so.6", "GLIBC_2.2.5", "GLIBC_2.41"]`). Useful for hermetic `SysRoot` tests.
#[must_use]
pub fn build_synthetic_elf64_verdef(version_tags: &[&str]) -> Vec<u8> {
    // Layout:
    //   [0..64]           Elf64_Ehdr (3 sections: NULL, .dynstr, .gnu.version_d)
    //   [64..64+dynstr]   .dynstr
    //   [aligned..+vd]    .gnu.version_d
    //   [aligned..+192]   Elf64_Shdr[3]
    let mut dynstr = vec![0u8];
    let mut name_offsets = Vec::with_capacity(version_tags.len());
    for tag in version_tags {
        let off = u32::try_from(dynstr.len()).unwrap_or(0);
        name_offsets.push(off);
        dynstr.extend_from_slice(tag.as_bytes());
        dynstr.push(0);
    }

    // Build Verdef + Verdaux pairs (each pair is 20 + 8 = 28 bytes).
    let mut verdef = Vec::new();
    for (idx, &name_off) in name_offsets.iter().enumerate() {
        let is_last = idx + 1 == name_offsets.len();
        let vd_flags: u16 = if idx == 0 { 1 } else { 0 }; // VER_FLG_BASE on first entry
        let vd_ndx: u16 = u16::try_from(idx + 1).unwrap_or(1);
        let vd_cnt: u16 = 1;
        let vd_hash: u32 = 0;
        let vd_aux: u32 = 20;
        let vd_next: u32 = if is_last { 0 } else { 28 };

        verdef.extend_from_slice(&1u16.to_le_bytes()); // vd_version = 1
        verdef.extend_from_slice(&vd_flags.to_le_bytes());
        verdef.extend_from_slice(&vd_ndx.to_le_bytes());
        verdef.extend_from_slice(&vd_cnt.to_le_bytes());
        verdef.extend_from_slice(&vd_hash.to_le_bytes());
        verdef.extend_from_slice(&vd_aux.to_le_bytes());
        verdef.extend_from_slice(&vd_next.to_le_bytes());
        // Elf64_Verdaux (8 bytes)
        verdef.extend_from_slice(&name_off.to_le_bytes());
        verdef.extend_from_slice(&0u32.to_le_bytes());
    }

    let dynstr_off = 64u64;
    let verdef_off = dynstr_off + dynstr.len() as u64;
    let shoff = verdef_off + verdef.len() as u64;

    let mut elf = Vec::new();
    // Elf64_Ehdr (64 bytes)
    let mut ehdr = [0u8; 64];
    ehdr[0..4].copy_from_slice(b"\x7fELF");
    ehdr[4] = 2; // ELFCLASS64
    ehdr[5] = 1; // ELFDATA2LSB
    ehdr[6] = 1; // EV_CURRENT
    ehdr[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    ehdr[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    ehdr[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    ehdr[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
    ehdr[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    ehdr[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    ehdr[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
    elf.extend_from_slice(&ehdr);
    elf.extend_from_slice(&dynstr);
    elf.extend_from_slice(&verdef);

    // Section 0: SHT_NULL
    elf.extend_from_slice(&[0u8; 64]);

    // Section 1: SHT_STRTAB (.dynstr)
    let mut sh1 = [0u8; 64];
    sh1[4..8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    sh1[24..32].copy_from_slice(&dynstr_off.to_le_bytes());
    sh1[32..40].copy_from_slice(&(dynstr.len() as u64).to_le_bytes());
    elf.extend_from_slice(&sh1);

    // Section 2: SHT_GNU_VERDEF (.gnu.version_d)
    let mut sh2 = [0u8; 64];
    sh2[4..8].copy_from_slice(&SHT_GNU_VERDEF.to_le_bytes());
    sh2[24..32].copy_from_slice(&verdef_off.to_le_bytes());
    sh2[32..40].copy_from_slice(&(verdef.len() as u64).to_le_bytes());
    sh2[40..44].copy_from_slice(&1u32.to_le_bytes()); // sh_link -> section 1 (.dynstr)
    sh2[44..48].copy_from_slice(&u32::try_from(version_tags.len()).unwrap_or(0).to_le_bytes()); // sh_info
    elf.extend_from_slice(&sh2);

    elf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TempDir;

    struct FakeRoot(TempDir);

    impl FakeRoot {
        fn new() -> Self {
            Self(TempDir::new("distro-test").expect("tempdir"))
        }

        fn sysroot(&self) -> SysRoot {
            SysRoot::at(self.0.path())
        }

        fn file(&self, rel: &str, content: &str) {
            let p = self.sysroot().path(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("mkdir");
            }
            fs::write(p, content).expect("write");
        }
    }

    #[test]
    fn elf_verdef_parser_extracts_max_glibc_and_ignores_private() {
        let elf = build_synthetic_elf64_verdef(&[
            "libc.so.6",
            "GLIBC_2.2.5",
            "GLIBC_2.38",
            "GLIBC_2.41",
            "GLIBC_PRIVATE",
            "GLIBC_ABI_DT_RELR",
        ]);
        let tags = parse_elf_verdef_tags(&elf).expect("parse verdef");
        assert!(tags.iter().any(|t| t == "GLIBC_2.41"));
        assert!(tags.iter().any(|t| t == "GLIBC_2.38"));
        assert_eq!(
            parse_elf_max_glibc(&elf).expect("max glibc"),
            Some(GlibcVersion::new(2, 41))
        );
    }

    #[test]
    fn elf_verdef_parser_rejects_corrupt_and_non_elf_payloads() {
        assert!(parse_elf_verdef_tags(b"not an elf").is_err());
        let mut bad = build_synthetic_elf64_verdef(&["libc.so.6", "GLIBC_2.39"]);
        // Corrupt ELF magic
        bad[0] = b'X';
        assert!(parse_elf_verdef_tags(&bad).is_err());
    }

    #[test]
    fn detect_host_glibc_version_reads_synthetic_libc_under_sysroot() {
        let root = FakeRoot::new();
        let elf = build_synthetic_elf64_verdef(&["libc.so.6", "GLIBC_2.36", "GLIBC_2.41"]);
        let libc_path = root.sysroot().path("/usr/lib/x86_64-linux-gnu/libc.so.6");
        fs::create_dir_all(libc_path.parent().expect("parent")).expect("mkdir");
        fs::write(&libc_path, elf).expect("write libc");

        assert_eq!(
            detect_host_glibc_version(&root.sysroot()),
            Some(GlibcVersion::new(2, 41))
        );
    }

    #[test]
    fn detect_ubuntu_flavors_from_dpkg_status_metapackages() {
        let cases = [
            ("kubuntu-desktop", DistroKind::Kubuntu),
            ("xubuntu-desktop", DistroKind::Xubuntu),
            ("lubuntu-desktop", DistroKind::Lubuntu),
            ("ubuntu-mate-desktop", DistroKind::UbuntuMate),
            ("ubuntu-budgie-desktop", DistroKind::UbuntuBudgie),
            ("ubuntustudio-desktop", DistroKind::UbuntuStudio),
            ("ubuntucinnamon-desktop", DistroKind::UbuntuCinnamon),
            ("ubuntu-unity-desktop", DistroKind::UbuntuUnity),
            ("ubuntukylin-desktop", DistroKind::UbuntuKylin),
            ("edubuntu-desktop", DistroKind::Edubuntu),
        ];
        for (meta_pkg, expected) in cases {
            let root = FakeRoot::new();
            root.file(
                "/etc/os-release",
                "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nPRETTY_NAME=\"Ubuntu 26.04 LTS\"\n",
            );
            root.file(
                "/var/lib/dpkg/status",
                &format!("Package: {meta_pkg}\nStatus: install ok installed\nVersion: 1.0\n\n"),
            );
            let prof = DistroProfile::detect(&root.sysroot());
            assert_eq!(prof.kind, expected, "metapackage {meta_pkg}");
            assert_eq!(prof.base, DebianBase::UbuntuResolute2604);
            assert!(prof.kind.is_ubuntu_official());
            assert!(prof.kind.is_ubuntu_family());
        }
    }

    #[test]
    fn detect_kubuntu_without_kubuntu_desktop_metapackage() {
        let root = FakeRoot::new();
        root.file(
            "/etc/os-release",
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        );
        root.file(
            "/var/lib/dpkg/status",
            "Package: kubuntu-settings-desktop\nStatus: install ok installed\nVersion: 1:24.04.1\n\n",
        );
        let prof = DistroProfile::detect(&root.sysroot());
        assert_eq!(prof.kind, DistroKind::Kubuntu);
        assert!(prof.kind.is_ubuntu_official());
        assert!(prof.kind.is_ubuntu_family());

        let dir_only = FakeRoot::new();
        dir_only.file(
            "/etc/os-release",
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        );
        fs::create_dir_all(dir_only.sysroot().path("/usr/share/kubuntu-default-settings"))
            .expect("mkdir kubuntu-default-settings");
        let dir_prof = DistroProfile::detect(&dir_only.sysroot());
        assert_eq!(dir_prof.kind, DistroKind::Kubuntu);
    }

    #[test]
    fn mx_version_takes_precedence_over_id_debian() {
        let root = FakeRoot::new();
        root.file(
            "/etc/os-release",
            "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"MX 25 Infinity\"\n",
        );
        root.file("/etc/mx-version", "MX-25_ahs_x64 Infinity October 2025\n");
        root.file("/proc/1/comm", "init\n");

        let prof = DistroProfile::detect(&root.sysroot());
        assert_eq!(prof.kind, DistroKind::MxLinux);
        assert_eq!(prof.base, DebianBase::Trixie13);
        assert_eq!(prof.init, InitKind::SysVinit);
        assert_eq!(prof.repo_governance, RepoGovernance::MxRepoManager);
        assert_eq!(prof.boot_governance, BootGovernance::MxBootTools);
        assert!(prof.mx_ahs_enabled);
    }

    #[test]
    fn lmde_vs_ubuntu_linux_mint_disambiguated_strictly() {
        let lmde = FakeRoot::new();
        lmde.file(
            "/etc/os-release",
            "ID=linuxmint\nVERSION_ID=\"7\"\nDEBIAN_CODENAME=trixie\nPRETTY_NAME=\"LMDE 7 (gigi)\"\n",
        );
        lmde.file("/etc/linuxmint/info", "RELEASE=7\nCODENAME=gigi\nEDITION=\"LMDE 7\"\n");
        let p_lmde = DistroProfile::detect(&lmde.sysroot());
        assert_eq!(p_lmde.kind, DistroKind::Lmde);
        assert_eq!(p_lmde.base, DebianBase::Trixie13);
        assert_eq!(p_lmde.repo_governance, RepoGovernance::MintSources);

        let mint = FakeRoot::new();
        mint.file(
            "/etc/os-release",
            "ID=linuxmint\nVERSION_ID=\"22\"\nUBUNTU_CODENAME=noble\nPRETTY_NAME=\"Linux Mint 22\"\n",
        );
        mint.file("/etc/linuxmint/info", "RELEASE=22\nCODENAME=wilma\n");
        let p_mint = DistroProfile::detect(&mint.sysroot());
        assert_eq!(p_mint.kind, DistroKind::LinuxMint);
        assert_eq!(p_mint.base, DebianBase::UbuntuNoble2404);
        assert!(p_mint.kind.is_ubuntu_family());
    }

    #[test]
    fn third_party_stable_repos_do_not_trigger_franken_mixed_on_sid() {
        let root = FakeRoot::new();
        root.file(
            "/etc/os-release",
            "PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\nNAME=\"Debian GNU/Linux\"\nVERSION_CODENAME=forky\nID=debian\n",
        );
        root.file("/etc/debian_version", "forky/sid\n");
        root.file(
            "/etc/apt/sources.list",
            "deb http://deb.debian.org/debian/ sid main contrib non-free non-free-firmware\n\
             deb http://deb.debian.org/debian/ experimental main contrib non-free non-free-firmware\n",
        );
        root.file(
            "/etc/apt/sources.list.d/google-chrome.sources",
            "Types: deb\nURIs: https://dl.google.com/linux/chrome/deb/\nSuites: stable\nComponents: main\n",
        );
        root.file(
            "/etc/apt/sources.list.d/syncthing.list",
            "deb https://apt.syncthing.net/ syncthing stable\n",
        );
        root.file(
            "/etc/apt/sources.list.d/cuda-debian13-x86_64.list",
            "deb https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64/ /\n",
        );

        let prof = DistroProfile::detect(&root.sysroot());
        assert_eq!(prof.kind, DistroKind::Debian);
        assert_eq!(prof.track, DebianTrack::Sid);
        assert!(!prof.track.is_franken_mixed());
        assert!(
            crate::shield::issue_permit::<crate::shield::AptPlanExec>(
                &prof,
                crate::shield::PermitStage::Stage2HelperLiveRoot,
                None,
                None,
            )
            .is_ok()
        );
    }
}
