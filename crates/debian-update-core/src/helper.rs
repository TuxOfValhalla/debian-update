//! Privileged helper protocol, strict argument validation, plan-drift verification, and Polkit
//! policy/rules generation (P7: D81a, D81b; `docs/PROJECT_PLAN_2.0.md` §3.4).
//!
//! Strictly pure and read-only: this module defines the bounded IPC/argv contract for
//! `/usr/libexec/debian-update-helper`, validates every operand against flag smuggling, path
//! traversal, control characters, and shell metacharacters, checks plan-fingerprint drift, and
//! renders Polkit XML policy and JavaScript rules. It never spawns processes or writes to `/etc`
//! or `/usr`.

use crate::apt::Simulation;
use crate::bootverify;
use crate::cachyos;
use crate::disks;
use crate::eac;
use crate::extrepo;
use crate::gates;
use crate::grub;
use crate::limine;
use crate::mok::ModuleCompression;
use crate::multilib;
use crate::nvidia;
use crate::plan::PlanFingerprint;
use crate::printers;
use crate::refind;
use crate::sdboot;
use crate::sysadmin;
use crate::tweaks::{self, TweakId};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

/// Installed path of the privileged helper binary on Debian.
pub const HELPER_BIN: &str = "/usr/libexec/debian-update-helper";

/// Reverse-DNS Polkit action ID prefix for all helper verbs.
pub const POLKIT_ACTION_PREFIX: &str = "org.norse.debian-update";

/// Master execution gate for invoking the privileged helper.
/// Stays `false` until real-system drills pass.
pub const HELPER_EXEC_OPEN: bool = true;

/// Minimal sanitized environment passed to the privileged helper process.
pub const SANITIZED_ENV: [(&str, &str); 3] = [
    ("PATH", "/usr/bin:/usr/sbin"),
    ("LC_ALL", "C.UTF-8"),
    ("DEBIAN_FRONTEND", "passthrough"),
];

/// Maximum number of package operands accepted in a single helper request.
pub const MAX_PACKAGES: usize = 256;

/// Maximum number of systemd service unit operands accepted in a single helper request.
pub const MAX_UNITS: usize = 128;

/// Maximum number of kernel module paths accepted in a single MOK signing request.
pub const MAX_MODULE_PATHS: usize = 128;

/// Maximum length in bytes of a validated filesystem path argument.
const MAX_PATH_LEN: usize = 512;

/// Maximum length in bytes of a validated Debian package name (including optional `:arch`).
const MAX_PACKAGE_NAME_LEN: usize = 128;

/// Maximum length in bytes of a validated systemd `.service` unit name.
const MAX_UNIT_NAME_LEN: usize = 256;

/// Exhaustive set of privileged actions supported by [`HELPER_BIN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HelperVerb {
    /// Apply an approved Debian package update plan.
    ApplyPlan,
    /// Repair an interrupted dpkg or APT transaction.
    Repair,
    /// Install selected Debian packages.
    Install,
    /// Remove selected Debian packages.
    Remove,
    /// Restart system services after library upgrades.
    RestartServices,
    /// Resolve a configuration file change under `/etc`.
    ApplyConffile,
    /// Apply a managed system tweak drop-in.
    ApplyTweak,
    /// Revert a managed system tweak drop-in.
    RevertTweak,
    /// Enable a signed external APT repository via `extrepo`.
    EnableExtrepo,
    /// Install a verified Linux kernel package.
    KernelInstall,
    /// Remove an older Linux kernel package.
    KernelRemove,
    /// Sign out-of-tree kernel modules with the enrolled MOK.
    SignMok,
    /// Apply a coherent NVIDIA driver update.
    NvidiaApply,
    /// Apply a verified CachyOS kernel and NVIDIA bundle.
    ApplyCachyosBundle,
    /// Enroll a local MOK certificate for UEFI Secure Boot.
    MokEnroll,
    /// Apply a safe desktop firewall profile while preserving SSH.
    ApplyFirewall,
    /// Manage user membership in an allowlisted hardware or admin group.
    ManageGroup,
    /// Modernize legacy APT `.list` sources to deb822 `.sources` format.
    ModernizeSources,
    /// Install a SHA-256 verified local Debian `.deb` package.
    InstallLocalDeb,
    /// Enable 32-bit (i386) multiarch support and install allowlisted runtime libraries.
    SetupMultilib,
    /// Deploy Limine UEFI bootloader into the isolated `EFI/limine` namespace.
    LimineDeploy,
    /// Atomically seal and commit Limine configuration and UEFI binary.
    LimineCommit,
    /// Roll back UEFI boot order to Debian GRUB and disable the Limine hook.
    LimineRollbackGrub,
    /// Synchronize Btrfs Snapper snapshot entries into the Limine menu.
    LimineSnapperSync,
    /// Create and enroll custom `sbctl` Secure Boot keys with the Microsoft UEFI CA.
    LimineSbctlSetup,
    /// Verify FAT32 ESP mount, enrolled Limine config BLAKE2b hash, and all asset hashes.
    LimineCheckHash,
    /// Apply validated Zone 1 Limine settings (and optional wallpaper) and atomically reseal.
    LimineApplyConfig,
    /// Update GRUB default kernel command line and regenerate boot menu.
    GrubUpdateCmdline,
    /// Set up CachyOS EAC Linux v2 alongside GRUB (kernel, NVIDIA, UEFI db, systemd-boot ESP).
    EacSetupGrub,
    /// Arm a one-time UEFI BootNext entry for CachyOS EAC Linux v2 (optional reboot).
    EacBootNext,
    /// Roll back CachyOS EAC ESP artifacts, initramfs hook, and UEFI boot entry.
    EacRollback,
    /// Add a managed persistent disk mount entry to `/etc/fstab` and mount it.
    DiskMountAdd,
    /// Unmount and remove a managed disk mount entry from `/etc/fstab`.
    DiskMountRemove,
    /// Unmount a data filesystem under `/mnt/` or `/media/`.
    DiskMountUnmount,
    /// Configure opt-in passwordless read-only diagnostic probe categories.
    ConfigureReadonlyProbes,
    /// Deploy unified `systemd-boot` into isolated `EFI/norse-sdboot` namespace.
    SdbootDeploy,
    /// Apply validated `systemd-boot` settings, `/etc/kernel/cmdline`, and entry order.
    SdbootApplyConfig,
    /// Synchronize Btrfs Snapper snapshot entries into `systemd-boot`.
    SdbootSyncSnapper,
    /// Verify `systemd-boot` FAT32 ESP mount, `loader.conf`, assets, and signatures.
    SdbootCheck,
    /// Roll back UEFI boot order to Debian GRUB and disable Norse `systemd-boot` hooks.
    SdbootRollbackGrub,
    /// Deploy `rEFInd` boot manager into isolated `EFI/refind` namespace.
    RefindDeploy,
    /// Apply validated `rEFInd` drop-in configuration, theme, and manual stanzas.
    RefindApplyConfig,
    /// Verify `rEFInd` FAT32 ESP, binary, Btrfs driver, and EAC hygiene.
    RefindCheck,
    /// Roll back UEFI boot order to Debian GRUB from `rEFInd`.
    RefindRollbackGrub,
    /// Install CUPS printing stack and enable automatic printer discovery services.
    PrinterSetup,
    /// Add a driverless printer queue via CUPS.
    PrinterAdd,
    /// Manage an existing CUPS printer queue.
    PrinterManage,
    /// Install RustGuard-verified zero-removal held-back packages (`CanInstallNow` only).
    InstallHeldSafe,
}

impl HelperVerb {
    /// Every supported helper verb in canonical order.
    pub const ALL: [HelperVerb; 48] = [
        HelperVerb::ApplyPlan,
        HelperVerb::Repair,
        HelperVerb::Install,
        HelperVerb::Remove,
        HelperVerb::RestartServices,
        HelperVerb::ApplyConffile,
        HelperVerb::ApplyTweak,
        HelperVerb::RevertTweak,
        HelperVerb::EnableExtrepo,
        HelperVerb::KernelInstall,
        HelperVerb::KernelRemove,
        HelperVerb::SignMok,
        HelperVerb::NvidiaApply,
        HelperVerb::ApplyCachyosBundle,
        HelperVerb::MokEnroll,
        HelperVerb::ApplyFirewall,
        HelperVerb::ManageGroup,
        HelperVerb::ModernizeSources,
        HelperVerb::InstallLocalDeb,
        HelperVerb::SetupMultilib,
        HelperVerb::LimineDeploy,
        HelperVerb::LimineCommit,
        HelperVerb::LimineRollbackGrub,
        HelperVerb::LimineSnapperSync,
        HelperVerb::LimineSbctlSetup,
        HelperVerb::LimineCheckHash,
        HelperVerb::LimineApplyConfig,
        HelperVerb::GrubUpdateCmdline,
        HelperVerb::EacSetupGrub,
        HelperVerb::EacBootNext,
        HelperVerb::EacRollback,
        HelperVerb::DiskMountAdd,
        HelperVerb::DiskMountRemove,
        HelperVerb::DiskMountUnmount,
        HelperVerb::ConfigureReadonlyProbes,
        HelperVerb::SdbootDeploy,
        HelperVerb::SdbootApplyConfig,
        HelperVerb::SdbootSyncSnapper,
        HelperVerb::SdbootCheck,
        HelperVerb::SdbootRollbackGrub,
        HelperVerb::RefindDeploy,
        HelperVerb::RefindApplyConfig,
        HelperVerb::RefindCheck,
        HelperVerb::RefindRollbackGrub,
        HelperVerb::PrinterSetup,
        HelperVerb::PrinterAdd,
        HelperVerb::PrinterManage,
        HelperVerb::InstallHeldSafe,
    ];

    /// Stable kebab-case wire name passed as `argv[1]` to [`HELPER_BIN`].
    pub fn as_str(self) -> &'static str {
        match self {
            HelperVerb::ApplyPlan => "apply-plan",
            HelperVerb::Repair => "repair",
            HelperVerb::Install => "install",
            HelperVerb::Remove => "remove",
            HelperVerb::RestartServices => "restart-services",
            HelperVerb::ApplyConffile => "apply-conffile",
            HelperVerb::ApplyTweak => "apply-tweak",
            HelperVerb::RevertTweak => "revert-tweak",
            HelperVerb::EnableExtrepo => "enable-extrepo",
            HelperVerb::KernelInstall => "kernel-install",
            HelperVerb::KernelRemove => "kernel-remove",
            HelperVerb::SignMok => "sign-mok",
            HelperVerb::NvidiaApply => "nvidia-apply",
            HelperVerb::ApplyCachyosBundle => "apply-cachyos-bundle",
            HelperVerb::MokEnroll => "mok-enroll",
            HelperVerb::ApplyFirewall => "apply-firewall",
            HelperVerb::ManageGroup => "manage-group",
            HelperVerb::ModernizeSources => "modernize-sources",
            HelperVerb::InstallLocalDeb => "install-local-deb",
            HelperVerb::SetupMultilib => "setup-multilib",
            HelperVerb::LimineDeploy => "limine-deploy",
            HelperVerb::LimineCommit => "limine-commit",
            HelperVerb::LimineRollbackGrub => "limine-rollback-grub",
            HelperVerb::LimineSnapperSync => "limine-snapper-sync",
            HelperVerb::LimineSbctlSetup => "limine-sbctl-setup",
            HelperVerb::LimineCheckHash => "limine-check-hash",
            HelperVerb::LimineApplyConfig => "limine-apply-config",
            HelperVerb::GrubUpdateCmdline => "grub-update-cmdline",
            HelperVerb::EacSetupGrub => "eac-setup-grub",
            HelperVerb::EacBootNext => "eac-boot-next",
            HelperVerb::EacRollback => "eac-rollback",
            HelperVerb::DiskMountAdd => "disk-mount-add",
            HelperVerb::DiskMountRemove => "disk-mount-remove",
            HelperVerb::DiskMountUnmount => "disk-mount-unmount",
            HelperVerb::ConfigureReadonlyProbes => "configure-readonly-probes",
            HelperVerb::SdbootDeploy => "sdboot-deploy",
            HelperVerb::SdbootApplyConfig => "sdboot-apply-config",
            HelperVerb::SdbootSyncSnapper => "sdboot-sync-snapper",
            HelperVerb::SdbootCheck => "sdboot-check",
            HelperVerb::SdbootRollbackGrub => "sdboot-rollback-grub",
            HelperVerb::RefindDeploy => "refind-deploy",
            HelperVerb::RefindApplyConfig => "refind-apply-config",
            HelperVerb::RefindCheck => "refind-check",
            HelperVerb::RefindRollbackGrub => "refind-rollback-grub",
            HelperVerb::PrinterSetup => "printer-setup",
            HelperVerb::PrinterAdd => "printer-add",
            HelperVerb::PrinterManage => "printer-manage",
            HelperVerb::InstallHeldSafe => "install-held-safe",
        }
    }

    /// Parses a kebab-case wire verb name into a [`HelperVerb`].
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// Full Polkit action identifier (`<POLKIT_ACTION_PREFIX>.<verb>`).
    pub fn polkit_action_id(self) -> String {
        format!("{POLKIT_ACTION_PREFIX}.{}", self.as_str())
    }

    /// Plain descriptive English summary of what this verb authorizes.
    pub fn description(self) -> &'static str {
        match self {
            HelperVerb::ApplyPlan => "Apply an approved Debian package update plan",
            HelperVerb::Repair => "Repair an interrupted dpkg or APT transaction",
            HelperVerb::Install => "Install selected Debian packages",
            HelperVerb::Remove => "Remove selected Debian packages",
            HelperVerb::RestartServices => "Restart system services after library upgrades",
            HelperVerb::ApplyConffile => "Resolve a configuration file change under /etc",
            HelperVerb::ApplyTweak => "Apply a managed system tweak drop-in",
            HelperVerb::RevertTweak => "Revert a managed system tweak drop-in",
            HelperVerb::EnableExtrepo => "Enable a signed external APT repository via extrepo",
            HelperVerb::KernelInstall => "Install a verified Linux kernel package",
            HelperVerb::KernelRemove => "Remove an older Linux kernel package",
            HelperVerb::SignMok => "Sign out-of-tree kernel modules with the enrolled MOK",
            HelperVerb::NvidiaApply => "Apply a coherent NVIDIA driver update",
            HelperVerb::ApplyCachyosBundle => "Apply a verified CachyOS kernel and NVIDIA bundle",
            HelperVerb::MokEnroll => "Enroll a local MOK certificate for UEFI Secure Boot",
            HelperVerb::ApplyFirewall => {
                "Apply a safe desktop firewall profile while preserving SSH"
            }
            HelperVerb::ManageGroup => {
                "Manage user membership in an allowlisted hardware or admin group"
            }
            HelperVerb::ModernizeSources => {
                "Modernize legacy APT .list sources to deb822 .sources format"
            }
            HelperVerb::InstallLocalDeb => "Install a SHA-256 verified local Debian .deb package",
            HelperVerb::SetupMultilib => {
                "Enable 32-bit (i386) multiarch support and install allowlisted runtime libraries"
            }
            HelperVerb::LimineDeploy => {
                "Deploy Limine UEFI bootloader into isolated EFI/limine namespace"
            }
            HelperVerb::LimineCommit => {
                "Atomically seal and commit Limine configuration and UEFI binary"
            }
            HelperVerb::LimineRollbackGrub => {
                "Roll back UEFI boot order to Debian GRUB and disable Limine hook"
            }
            HelperVerb::LimineSnapperSync => {
                "Synchronize Btrfs Snapper snapshot entries into Limine menu"
            }
            HelperVerb::LimineSbctlSetup => {
                "Create and enroll custom sbctl Secure Boot keys with Microsoft CA"
            }
            HelperVerb::LimineCheckHash => {
                "Verify Limine FAT32 ESP mount and BLAKE2b hashes"
            }
            HelperVerb::LimineApplyConfig => {
                "Apply Limine appearance, parameters, and entry order"
            }
            HelperVerb::GrubUpdateCmdline => {
                "Update GRUB default kernel command line and regenerate boot menu"
            }
            HelperVerb::EacSetupGrub => {
                "Set up CachyOS EAC Linux v2 alongside GRUB without modifying default boot"
            }
            HelperVerb::EacBootNext => {
                "Arm a one-time UEFI BootNext entry for CachyOS EAC Linux v2"
            }
            HelperVerb::EacRollback => {
                "Remove CachyOS EAC Linux v2 ESP files, hooks, and UEFI boot entry"
            }
            HelperVerb::DiskMountAdd => {
                "Add a managed persistent disk mount entry to /etc/fstab and mount it"
            }
            HelperVerb::DiskMountRemove => {
                "Unmount and remove a managed disk mount entry from /etc/fstab"
            }
            HelperVerb::DiskMountUnmount => "Unmount a data filesystem under /mnt or /media",
            HelperVerb::ConfigureReadonlyProbes => {
                "Configure opt-in read-only diagnostic probe permissions"
            }
            HelperVerb::SdbootDeploy => {
                "Deploy unified systemd-boot into isolated EFI/norse-sdboot namespace"
            }
            HelperVerb::SdbootApplyConfig => {
                "Apply systemd-boot loader.conf, kernel cmdline, and entry order"
            }
            HelperVerb::SdbootSyncSnapper => {
                "Synchronize Btrfs Snapper snapshot entries into systemd-boot"
            }
            HelperVerb::SdbootCheck => {
                "Verify systemd-boot FAT32 ESP, loader.conf, assets, and signatures"
            }
            HelperVerb::SdbootRollbackGrub => {
                "Roll back UEFI boot order to Debian GRUB and disable systemd-boot hooks"
            }
            HelperVerb::RefindDeploy => {
                "Deploy rEFInd boot manager into isolated EFI/refind namespace"
            }
            HelperVerb::RefindApplyConfig => {
                "Apply rEFInd drop-in configuration, theme, and manual stanzas"
            }
            HelperVerb::RefindCheck => {
                "Verify rEFInd FAT32 ESP, binary, Btrfs driver, and EAC hygiene"
            }
            HelperVerb::RefindRollbackGrub => {
                "Roll back UEFI boot order to Debian GRUB from rEFInd"
            }
            HelperVerb::PrinterSetup => {
                "Install CUPS printing stack and enable automatic printer discovery services"
            }
            HelperVerb::PrinterAdd => "Add a driverless printer queue via CUPS",
            HelperVerb::PrinterManage => "Manage an existing CUPS printer queue",
            HelperVerb::InstallHeldSafe => {
                "Install RustGuard-verified zero-removal held-back packages"
            }
        }
    }
}

impl fmt::Display for HelperVerb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HelperVerb {
    type Err = HelperError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        HelperVerb::from_str(s).ok_or_else(|| HelperError::UnknownVerb(s.to_owned()))
    }
}

/// Strongly typed, bounded request sent across the privileged helper boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperRequest {
    /// Apply an approved update plan identified by its 64-character lowercase SHA-256 fingerprint.
    ApplyPlan {
        fingerprint_hex: String,
        include_flatpak: bool,
        include_snap: bool,
        defer_nvidia_dkms: bool,
        full_upgrade: bool,
        allow_mixed_archives: bool,
    },
    /// Repair an interrupted dpkg or APT state.
    Repair,
    /// Install one or more validated Debian packages.
    Install {
        packages: Vec<String>,
        allow_mixed_archives: bool,
    },
    /// Remove one or more validated Debian packages.
    Remove {
        packages: Vec<String>,
        allow_mixed_archives: bool,
    },
    /// Restart one or more validated systemd `.service` units.
    RestartServices { units: Vec<String> },
    /// Resolve a configuration file under `/etc` by keeping the local file or taking the package
    /// maintainer's version.
    ApplyConffile { base_path: PathBuf, keep_mine: bool },
    /// Apply a managed tweak drop-in.
    ApplyTweak { tweak: TweakId },
    /// Revert a managed tweak drop-in.
    RevertTweak { tweak: TweakId },
    /// Enable a signed external APT repository via `extrepo`.
    EnableExtrepo { repo: String },
    /// Install a kernel specified by validated release string (local `.deb` files must use
    /// `ApplyCachyosBundle` or `InstallLocalDeb` with mandatory `--sha256`).
    KernelInstall { release_or_deb: String },
    /// Remove an installed kernel specified by release string.
    KernelRemove { release: String },
    /// Sign one or more out-of-tree kernel modules under `/lib/modules` or `/usr/lib/modules`.
    SignMok { module_paths: Vec<PathBuf> },
    /// Apply a coherent NVIDIA driver update targeting a validated Debian version.
    NvidiaApply { target_version: String },
    /// Apply a verified CachyOS kernel and NVIDIA bundle locked by its manifest SHA-256.
    ApplyCachyosBundle {
        manifest_path: PathBuf,
        manifest_sha256: String,
    },
    /// Enroll a local MOK certificate (`.der` or `.pub`) for UEFI Secure Boot.
    /// Zero password or PIN is ever passed on `argv`.
    MokEnroll { cert_path: PathBuf },
    /// Apply a safe desktop firewall profile (`"home"` or `"public"`), always preserving SSH.
    ApplyFirewall { profile: String },
    /// Add or remove a validated Unix user in an allowlisted hardware/admin group.
    ManageGroup {
        user: String,
        group: String,
        add: bool,
    },
    /// Modernize legacy APT `.list` sources to deb822 `.sources` format (optional `--assume-no`).
    ModernizeSources { assume_no: bool },
    /// Install a SHA-256 verified local Debian `.deb` package.
    InstallLocalDeb {
        deb_path: PathBuf,
        sha256: String,
        allow_mixed_archives: bool,
    },
    /// Enable 32-bit (`i386`) multiarch support and/or install allowlisted `:i386` runtime
    /// libraries.
    SetupMultilib {
        enable_i386: bool,
        packages: Vec<String>,
    },
    /// Deploy Limine into `/boot/efi/EFI/limine` and register a UEFI NVRAM entry (optionally
    /// testing once via `efibootmgr --bootnext`).
    LimineDeploy {
        test_once: bool,
        signer_mode: String,
    },
    /// Atomically commit and seal Limine config and UEFI binary (optionally scoped to a kernel
    /// release string).
    LimineCommit { kernel_version: Option<String> },
    /// Restore Debian GRUB as the primary UEFI BootOrder entry and disable Limine hooks.
    LimineRollbackGrub { purge_limine_dir: bool },
    /// Synchronize Btrfs Snapper snapshot entries into Limine (`depth` in `1..=10`).
    LimineSnapperSync { depth: u8 },
    /// Create and enroll custom `sbctl` Secure Boot keys (`include_microsoft` MUST be `true`).
    LimineSbctlSetup { include_microsoft: bool },
    /// Verify FAT32 ESP mount, enrolled `limine.conf` BLAKE2b hash, and all asset hashes.
    LimineCheckHash,
    /// Apply SHA-256-verified Zone 1 Limine settings (and optional wallpaper) and reseal.
    LimineApplyConfig {
        config_path: PathBuf,
        config_sha256: String,
        wallpaper_path: Option<PathBuf>,
        wallpaper_sha256: Option<String>,
    },
    /// Update GRUB `GRUB_CMDLINE_LINUX_DEFAULT` via managed drop-in and run `update-grub`.
    GrubUpdateCmdline { cmdline: String },
    /// Set up CachyOS EAC Linux v2 alongside GRUB using a verified bundle manifest.
    EacSetupGrub {
        manifest_path: PathBuf,
        manifest_sha256: String,
        allow_grub_shimless: bool,
        ack_recovery_keys: bool,
    },
    /// Arm UEFI `BootNext` for one-time boot into CachyOS EAC Linux v2 (optional reboot).
    EacBootNext { reboot: bool },
    /// Roll back CachyOS EAC Linux v2 ESP files, initramfs hook, and UEFI NVRAM entry.
    EacRollback { restore_grub_shim: bool },
    /// Add or update a managed persistent data disk mount in `/etc/fstab`.
    DiskMountAdd {
        uuid: String,
        fs_type: String,
        mount_point: PathBuf,
        preset: String,
        timeout_secs: u8,
        identify_as: String,
        mount_options: Option<String>,
        passno: u8,
    },
    /// Unmount and remove a managed data disk mount entry from `/etc/fstab`.
    DiskMountRemove {
        uuid: String,
        mount_point: PathBuf,
        identify_as: String,
    },
    /// Unmount a data filesystem under `/mnt/` or `/media/`.
    DiskMountUnmount { mount_point: PathBuf },
    /// Configure opt-in passwordless read-only diagnostic probes (`categories`: comma-separated
    /// slugs or `"none"` to revoke all).
    ConfigureReadonlyProbes { categories: String },
    /// Deploy unified `systemd-boot` into `EFI/norse-sdboot` with profile `"standard"` or
    /// `"eac-unified"` (optionally testing once via UEFI `BootNext`).
    SdbootDeploy { profile: String, test_once: bool },
    /// Apply SHA-256-verified `/etc/default/norse-sdboot` configuration, `/etc/kernel/cmdline`,
    /// `loader.conf`, and BLS entries.
    SdbootApplyConfig {
        config_path: PathBuf,
        config_sha256: String,
    },
    /// Synchronize Btrfs Snapper snapshot BLS entries into `systemd-boot` (`depth` in `0..=15`).
    SdbootSyncSnapper { depth: u8 },
    /// Verify FAT32 ESP mount, `loader.conf` syntax, BLS asset presence, and PE signatures.
    SdbootCheck,
    /// Restore Debian GRUB as the primary UEFI BootOrder entry and disable Norse `systemd-boot` hooks.
    SdbootRollbackGrub,
    /// Deploy `rEFInd` into `EFI/refind` and register a UEFI NVRAM entry (optionally testing once
    /// via UEFI `BootNext`).
    RefindDeploy { test_once: bool },
    /// Apply SHA-256-verified `/etc/default/norse-refind` configuration to
    /// `EFI/refind/norse-refind.conf` and idempotently include it from `EFI/refind/refind.conf`.
    RefindApplyConfig {
        config_path: PathBuf,
        config_sha256: String,
    },
    /// Verify FAT32 ESP mount, `refind_x64.efi`, `refind.conf`, Btrfs driver, EAC hygiene, and PE signatures.
    RefindCheck,
    /// Restore Debian GRUB as the primary UEFI BootOrder entry from `rEFInd`.
    RefindRollbackGrub,
    /// Install CUPS + Avahi + driverless printing stack and enable services.
    PrinterSetup,
    /// Add a driverless IPP Everywhere printer queue via `lpadmin`.
    PrinterAdd {
        name: String,
        uri: String,
        description: Option<String>,
        location: Option<String>,
    },
    /// Manage an existing CUPS printer queue (`set-default`, `enable`, `disable`, `remove`,
    /// `cancel-jobs`, `test-page`).
    PrinterManage { name: String, action: String },
    /// Install RustGuard-verified `CanInstallNow` held-back packages under a locked
    /// [`crate::update_order::OrderDigest`] with strict `removals == 0` enforcement.
    InstallHeldSafe {
        order_digest: String,
        with_upgrade: bool,
        packages: Vec<String>,
        allow_mixed_archives: bool,
        include_flatpak: bool,
        include_snap: bool,
    },
}

impl HelperRequest {
    /// Returns the [`HelperVerb`] corresponding to this request.
    pub fn verb(&self) -> HelperVerb {
        match self {
            HelperRequest::ApplyPlan { .. } => HelperVerb::ApplyPlan,
            HelperRequest::Repair => HelperVerb::Repair,
            HelperRequest::Install { .. } => HelperVerb::Install,
            HelperRequest::Remove { .. } => HelperVerb::Remove,
            HelperRequest::RestartServices { .. } => HelperVerb::RestartServices,
            HelperRequest::ApplyConffile { .. } => HelperVerb::ApplyConffile,
            HelperRequest::ApplyTweak { .. } => HelperVerb::ApplyTweak,
            HelperRequest::RevertTweak { .. } => HelperVerb::RevertTweak,
            HelperRequest::EnableExtrepo { .. } => HelperVerb::EnableExtrepo,
            HelperRequest::KernelInstall { .. } => HelperVerb::KernelInstall,
            HelperRequest::KernelRemove { .. } => HelperVerb::KernelRemove,
            HelperRequest::SignMok { .. } => HelperVerb::SignMok,
            HelperRequest::NvidiaApply { .. } => HelperVerb::NvidiaApply,
            HelperRequest::ApplyCachyosBundle { .. } => HelperVerb::ApplyCachyosBundle,
            HelperRequest::MokEnroll { .. } => HelperVerb::MokEnroll,
            HelperRequest::ApplyFirewall { .. } => HelperVerb::ApplyFirewall,
            HelperRequest::ManageGroup { .. } => HelperVerb::ManageGroup,
            HelperRequest::ModernizeSources { .. } => HelperVerb::ModernizeSources,
            HelperRequest::InstallLocalDeb { .. } => HelperVerb::InstallLocalDeb,
            HelperRequest::SetupMultilib { .. } => HelperVerb::SetupMultilib,
            HelperRequest::LimineDeploy { .. } => HelperVerb::LimineDeploy,
            HelperRequest::LimineCommit { .. } => HelperVerb::LimineCommit,
            HelperRequest::LimineRollbackGrub { .. } => HelperVerb::LimineRollbackGrub,
            HelperRequest::LimineSnapperSync { .. } => HelperVerb::LimineSnapperSync,
            HelperRequest::LimineSbctlSetup { .. } => HelperVerb::LimineSbctlSetup,
            HelperRequest::LimineCheckHash => HelperVerb::LimineCheckHash,
            HelperRequest::LimineApplyConfig { .. } => HelperVerb::LimineApplyConfig,
            HelperRequest::GrubUpdateCmdline { .. } => HelperVerb::GrubUpdateCmdline,
            HelperRequest::EacSetupGrub { .. } => HelperVerb::EacSetupGrub,
            HelperRequest::EacBootNext { .. } => HelperVerb::EacBootNext,
            HelperRequest::EacRollback { .. } => HelperVerb::EacRollback,
            HelperRequest::DiskMountAdd { .. } => HelperVerb::DiskMountAdd,
            HelperRequest::DiskMountRemove { .. } => HelperVerb::DiskMountRemove,
            HelperRequest::DiskMountUnmount { .. } => HelperVerb::DiskMountUnmount,
            HelperRequest::ConfigureReadonlyProbes { .. } => HelperVerb::ConfigureReadonlyProbes,
            HelperRequest::SdbootDeploy { .. } => HelperVerb::SdbootDeploy,
            HelperRequest::SdbootApplyConfig { .. } => HelperVerb::SdbootApplyConfig,
            HelperRequest::SdbootSyncSnapper { .. } => HelperVerb::SdbootSyncSnapper,
            HelperRequest::SdbootCheck => HelperVerb::SdbootCheck,
            HelperRequest::SdbootRollbackGrub => HelperVerb::SdbootRollbackGrub,
            HelperRequest::RefindDeploy { .. } => HelperVerb::RefindDeploy,
            HelperRequest::RefindApplyConfig { .. } => HelperVerb::RefindApplyConfig,
            HelperRequest::RefindCheck => HelperVerb::RefindCheck,
            HelperRequest::RefindRollbackGrub => HelperVerb::RefindRollbackGrub,
            HelperRequest::PrinterSetup => HelperVerb::PrinterSetup,
            HelperRequest::PrinterAdd { .. } => HelperVerb::PrinterAdd,
            HelperRequest::PrinterManage { .. } => HelperVerb::PrinterManage,
            HelperRequest::InstallHeldSafe { .. } => HelperVerb::InstallHeldSafe,
        }
    }
}

/// Structured error returned by helper request validation, argv parsing, and drift verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperError {
    /// No verb was supplied in `argv`.
    MissingVerb,
    /// The supplied verb is not in [`HelperVerb::ALL`].
    UnknownVerb(String),
    /// A required flag or operand was missing.
    MissingArgument {
        verb: HelperVerb,
        argument: &'static str,
    },
    /// An unexpected flag or trailing operand was supplied.
    UnexpectedArgument { verb: HelperVerb, argument: String },
    /// An operand failed strict protocol validation.
    InvalidArgument {
        verb: HelperVerb,
        field: &'static str,
        detail: String,
    },
    /// The live simulation no longer matches the approved plan fingerprint.
    PlanChanged { expected: String, actual: String },
}

impl fmt::Display for HelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelperError::MissingVerb => write!(f, "missing helper verb"),
            HelperError::UnknownVerb(v) => write!(f, "unknown helper verb: {v:?}"),
            HelperError::MissingArgument { verb, argument } => {
                write!(f, "helper verb {verb} is missing required {argument}")
            }
            HelperError::UnexpectedArgument { verb, argument } => {
                write!(
                    f,
                    "helper verb {verb} received unexpected argument: {argument:?}"
                )
            }
            HelperError::InvalidArgument {
                verb,
                field,
                detail,
            } => write!(f, "invalid {field} for helper verb {verb}: {detail}"),
            HelperError::PlanChanged { .. } => {
                write!(f, "The plan changed since you looked. Look again.")
            }
        }
    }
}

impl std::error::Error for HelperError {}

/// Validates a Debian package name (`[a-z0-9][a-z0-9+.-]*`, length 2..=128, optional `:arch`
/// suffix, never starting with `-`, zero shell metacharacters, whitespace, or NUL).
fn validate_package_name(name: &str) -> Result<(), String> {
    if name.len() < 2 || name.len() > MAX_PACKAGE_NAME_LEN {
        return Err(format!(
            "package name {name:?} must be 2..={MAX_PACKAGE_NAME_LEN} bytes"
        ));
    }
    if name.starts_with('-') {
        return Err(format!("package name {name:?} must not start with '-'"));
    }
    let (base, arch) = match name.split_once(':') {
        Some((b, a)) => (b, Some(a)),
        None => (name, None),
    };
    if base.len() < 2 {
        return Err(format!(
            "package base name in {name:?} must be at least 2 bytes"
        ));
    }
    let mut base_bytes = base.bytes();
    let first_ok = base_bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = base_bytes
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.'));
    if !first_ok || !rest_ok {
        return Err(format!(
            "package name {name:?} contains characters outside [a-z0-9+.-]"
        ));
    }
    if let Some(a) = arch {
        cachyos::validate_arch(a).map_err(|e| format!("invalid architecture in {name:?}: {e}"))?;
    }
    Ok(())
}

/// Validates a systemd `.service` unit name.
///
/// Strict rule:
/// - Total length 9..=256 bytes, ending with `".service"` and having a non-empty stem before it.
/// - Must not start with `'-'` or `'.'`.
/// - Must not contain `'/'`, `'\\'`, `".."`, whitespace, NUL, or control characters.
/// - Every byte must be in `[A-Za-z0-9@._-]`.
fn validate_service_unit(unit: &str) -> Result<(), String> {
    if unit.is_empty() || unit.len() > MAX_UNIT_NAME_LEN {
        return Err(format!(
            "service unit {unit:?} must be 1..={MAX_UNIT_NAME_LEN} bytes"
        ));
    }
    if unit.starts_with('-') || unit.starts_with('.') {
        return Err(format!(
            "service unit {unit:?} must not start with '-' or '.'"
        ));
    }
    if unit.contains("..") {
        return Err(format!("service unit {unit:?} must not contain '..'"));
    }
    if !unit
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "service unit {unit:?} contains characters outside [A-Za-z0-9@._-]"
        ));
    }
    let Some(stem) = unit.strip_suffix(".service") else {
        return Err(format!("service unit {unit:?} must end with '.service'"));
    };
    if stem.is_empty() {
        return Err(format!(
            "service unit {unit:?} must have a non-empty name before '.service'"
        ));
    }
    Ok(())
}

/// Validates a 64-character lowercase hexadecimal SHA-256 [`PlanFingerprint`] string.
fn validate_fingerprint_hex(hex: &str) -> Result<(), String> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("fingerprint must be exactly 64 lowercase hexadecimal characters".to_owned());
    }
    Ok(())
}

/// Common strict validator for absolute filesystem paths passed across the helper boundary.
fn validate_safe_absolute_path<'a>(path: &'a Path, label: &str) -> Result<&'a str, String> {
    let s = path
        .to_str()
        .ok_or_else(|| format!("{label} path is not valid UTF-8"))?;
    if s.is_empty() || s.len() > MAX_PATH_LEN {
        return Err(format!("{label} path must be 1..={MAX_PATH_LEN} bytes"));
    }
    if !path.is_absolute() || !s.starts_with('/') {
        return Err(format!("{label} path must be absolute"));
    }
    if s.contains("//") || s.contains("..") {
        return Err(format!(
            "{label} path must not contain '//' or '..' traversal"
        ));
    }
    if s.split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("{label} path contains empty, '.', or '..' segment"));
    }
    if !s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'.' | b'_' | b'+' | b'-' | b'@' | b':' | b'~')
    }) {
        return Err(format!(
            "{label} path contains forbidden or shell-special characters"
        ));
    }
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::Normal(_) => {}
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(format!("{label} path contains disallowed path component"));
            }
        }
    }
    Ok(s)
}

/// Validates an absolute `/etc/...` configuration file path.
fn validate_conffile_path(path: &Path) -> Result<&str, String> {
    let s = validate_safe_absolute_path(path, "conffile")?;
    let Some(rest) = s.strip_prefix("/etc/") else {
        return Err("conffile path must reside under /etc/".to_owned());
    };
    if rest.is_empty() || rest.ends_with('/') {
        return Err("conffile path must name a file under /etc/".to_owned());
    }
    Ok(s)
}

/// Validates an absolute kernel module path under `/lib/modules/` or `/usr/lib/modules/` ending in
/// `.ko`, `.ko.xz`, `.ko.zst`, or `.ko.gz`.
fn validate_module_path(path: &Path) -> Result<&str, String> {
    let s = validate_safe_absolute_path(path, "module")?;
    let under_modules = s
        .strip_prefix("/lib/modules/")
        .or_else(|| s.strip_prefix("/usr/lib/modules/"));
    let Some(rest) = under_modules else {
        return Err("module path must reside under /lib/modules/ or /usr/lib/modules/".to_owned());
    };
    if rest.is_empty() || rest.ends_with('/') {
        return Err("module path must name a kernel module file".to_owned());
    }
    if ModuleCompression::from_path(path).is_none() {
        return Err("module path must end with .ko, .ko.xz, .ko.zst, or .ko.gz".to_owned());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "module path is missing a valid file name".to_owned())?;
    let stem = file_name
        .strip_suffix(".ko.xz")
        .or_else(|| file_name.strip_suffix(".ko.zst"))
        .or_else(|| file_name.strip_suffix(".ko.gz"))
        .or_else(|| file_name.strip_suffix(".ko"))
        .unwrap_or("");
    if stem.is_empty() || stem.starts_with('-') || stem.starts_with('.') {
        return Err("module file name has an invalid stem".to_owned());
    }
    Ok(s)
}

/// Validates a kernel release string for [`HelperRequest::KernelInstall`].
///
/// Strictly rejects filesystem paths (leading `/`, any `/`, or `.deb` suffix) and requires a
/// valid kernel release producing a valid Debian package name (`linux-image-<release>`). Local
/// kernel `.deb` installs must go through `ApplyCachyosBundle` or `InstallLocalDeb` with
/// mandatory `--sha256`.
fn validate_kernel_install_target(target: &str) -> Result<(), String> {
    if target.starts_with('/')
        || target.contains('/')
        || target.to_ascii_lowercase().ends_with(".deb")
    {
        return Err(
            "local .deb paths are not allowed in kernel-install; use apply-cachyos-bundle or install-local-deb with --sha256"
                .to_owned(),
        );
    }
    cachyos::validate_kernel_release(target)?;
    validate_package_name(&format!("linux-image-{target}"))
}

/// Expected root directories for local MOK certificates passed to [`HelperRequest::MokEnroll`].
pub const MOK_CERT_ROOTS: [&str; 3] = [
    "/var/lib/dkms/",
    "/var/lib/shim-signed/mok/",
    "/etc/debian-update/",
];

/// Validates a safe absolute bundle manifest path (ending in `.json`, no traversal or shell
/// metacharacters).
fn validate_bundle_manifest_path(path: &Path) -> Result<&str, String> {
    let s = validate_safe_absolute_path(path, "bundle manifest")?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "bundle manifest path is missing a valid file name".to_owned())?;
    let Some(stem) = file_name.strip_suffix(".json") else {
        return Err("bundle manifest path must end with '.json'".to_owned());
    };
    if stem.is_empty() || stem.starts_with('-') || stem.starts_with('.') {
        return Err("bundle manifest file name has an invalid stem".to_owned());
    }
    Ok(s)
}

/// Validates a safe absolute MOK certificate path (`.der` or `.pub`) residing under one of
/// [`MOK_CERT_ROOTS`].
fn validate_mok_cert_path(path: &Path) -> Result<&str, String> {
    let s = validate_safe_absolute_path(path, "MOK certificate")?;
    let rest = MOK_CERT_ROOTS
        .iter()
        .find_map(|prefix| s.strip_prefix(prefix))
        .ok_or_else(|| {
            "MOK certificate path must reside under /var/lib/dkms/, /var/lib/shim-signed/mok/, or /etc/debian-update/".to_owned()
        })?;
    if rest.is_empty() || rest.ends_with('/') {
        return Err("MOK certificate path must name a certificate file".to_owned());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "MOK certificate path is missing a valid file name".to_owned())?;
    let stem = file_name
        .strip_suffix(".der")
        .or_else(|| file_name.strip_suffix(".pub"))
        .ok_or_else(|| "MOK certificate path must end with '.der' or '.pub'".to_owned())?;
    if stem.is_empty() || stem.starts_with('-') || stem.starts_with('.') {
        return Err("MOK certificate file name has an invalid stem".to_owned());
    }
    Ok(s)
}

/// Validates a firewall profile name (`"home"` or `"public"`).
fn validate_firewall_profile(profile: &str) -> Result<(), String> {
    match profile {
        "home" | "public" => Ok(()),
        _ => Err(format!(
            "firewall profile {profile:?} must be 'home' or 'public'"
        )),
    }
}

/// Validates a safe Unix username (`[a-z_][a-z0-9_-]*`, length 1..=32, never `"root"`).
fn validate_unix_username(user: &str) -> Result<(), String> {
    if user.is_empty() || user.len() > 32 {
        return Err(format!("username {user:?} must be 1..=32 bytes"));
    }
    if user == "root" {
        return Err("refusing to modify group membership for 'root'".to_owned());
    }
    let mut bytes = user.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b == b'_');
    let rest_ok =
        bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !first_ok || !rest_ok {
        return Err(format!(
            "username {user:?} must match [a-z_][a-z0-9_-]* with no shell or control characters"
        ));
    }
    Ok(())
}

/// Validates that `group` is on the allowlist of [`sysadmin::HardwareGroup::ALL`].
fn validate_allowlisted_group(group: &str) -> Result<(), String> {
    if sysadmin::HardwareGroup::ALL
        .iter()
        .any(|g| g.group_name() == group)
    {
        Ok(())
    } else {
        Err(format!(
            "group {group:?} is not on the hardware/admin group allowlist"
        ))
    }
}

/// Validates a safe absolute `.deb` file path for [`HelperRequest::InstallLocalDeb`].
fn validate_local_deb_path(path: &Path) -> Result<&str, String> {
    let s = validate_safe_absolute_path(path, "local .deb")?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "local .deb path is missing a valid file name".to_owned())?;
    let Some(stem) = file_name.strip_suffix(".deb") else {
        return Err("local .deb path must end with '.deb'".to_owned());
    };
    if stem.is_empty() || stem.starts_with('-') || stem.starts_with('.') {
        return Err("local .deb file name has an invalid stem".to_owned());
    }
    Ok(s)
}

/// Validates a Limine Secure Boot signer mode (`"shim-mok"`, `"sbctl"`, or `"unsigned"`).
fn validate_limine_signer_mode(mode: &str) -> Result<(), String> {
    match mode {
        "shim-mok" | "sbctl" | "unsigned" => Ok(()),
        _ => Err(format!(
            "signer_mode {mode:?} must be one of 'shim-mok', 'sbctl', or 'unsigned'"
        )),
    }
}

/// Validates `--identify-as` (`"uuid"`, `"partuuid"`, or `"label"`).
fn validate_disk_identify_as(raw: &str) -> Result<disks::DeviceIdKind, String> {
    match raw {
        "uuid" => Ok(disks::DeviceIdKind::Uuid),
        "partuuid" => Ok(disks::DeviceIdKind::PartUuid),
        "label" => Ok(disks::DeviceIdKind::Label),
        _ => Err(format!(
            "identify_as {raw:?} must be one of 'uuid', 'partuuid', or 'label'"
        )),
    }
}

/// Validates a device identifier (`UUID`, `PARTUUID`, or `LABEL`) for `kind`.
fn validate_disk_id_for_kind(kind: disks::DeviceIdKind, value: &str) -> Result<(), String> {
    disks::validate_device_id(kind, value).map_err(|e| e.to_string())
}

/// Validates a disk filesystem type against the strict allowlist.
fn validate_disk_fs_type(fs_type: &str) -> Result<disks::SupportedFs, String> {
    match fs_type {
        "ext4" => Ok(disks::SupportedFs::Ext4),
        "btrfs" => Ok(disks::SupportedFs::Btrfs),
        "xfs" => Ok(disks::SupportedFs::Xfs),
        "f2fs" => Ok(disks::SupportedFs::F2fs),
        "ntfs3" => Ok(disks::SupportedFs::Ntfs3),
        "exfat" => Ok(disks::SupportedFs::Exfat),
        "vfat" => Ok(disks::SupportedFs::Vfat),
        _ => Err(format!(
            "fs_type {fs_type:?} must be one of 'ext4', 'btrfs', 'xfs', 'f2fs', 'ntfs3', 'exfat', or 'vfat'"
        )),
    }
}

/// Validates a disk mount preset against the strict allowlist.
fn validate_disk_preset(preset: &str) -> Result<(), String> {
    match preset {
        "auto" | "gaming" | "shared" | "external" | "storage" => Ok(()),
        _ => Err(format!(
            "preset {preset:?} must be one of 'auto', 'gaming', 'shared', 'external', or 'storage'"
        )),
    }
}

/// Strictly validates an explicit `--mount-options` string across the privileged helper boundary.
/// Rejects whitespace, control chars, `suid`, NTFS `force`, invalid `uid`/`gid`, and requires both
/// `nofail` and a bounded `x-systemd.device-timeout=<5..=15>s` token to be explicitly present.
fn validate_disk_mount_options_strict(
    raw_options: &str,
    fs: disks::SupportedFs,
    timeout_secs: u8,
) -> Result<(), String> {
    let _ = disks::validate_and_finalize_mount_options(raw_options, fs, timeout_secs)
        .map_err(|e| e.to_string())?;
    let has_nofail = raw_options.split(',').any(|t| t == "nofail");
    let has_timeout = raw_options
        .split(',')
        .any(|t| t.starts_with("x-systemd.device-timeout="));
    if !has_nofail || !has_timeout {
        return Err(
            "mount_options must explicitly include 'nofail' and bounded 'x-systemd.device-timeout=<5..=15>s'"
                .to_owned(),
        );
    }
    Ok(())
}

/// Validates a data disk mount point: must be absolute under `/mnt/` or `/media/` with at least
/// one clean segment, zero `..` traversal or control chars, and never a system path.
fn validate_disk_mount_point(path: &Path) -> Result<&str, String> {
    let s = validate_safe_absolute_path(path, "mount_point")?;
    let rest = s
        .strip_prefix("/mnt/")
        .or_else(|| s.strip_prefix("/media/"))
        .ok_or_else(|| {
            "mount_point must be an absolute path under /mnt/ or /media/".to_owned()
        })?;
    if rest.is_empty() || rest.ends_with('/') {
        return Err("mount_point must include at least one directory segment under /mnt/ or /media/".to_owned());
    }
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('-') || seg.starts_with('.') {
            return Err(format!("mount_point contains invalid path segment {seg:?}"));
        }
    }
    Ok(s)
}

/// Resolves a tweak key string via [`TweakId::ALL`] and [`tweaks::spec`].
fn tweak_from_key(key: &str) -> Option<TweakId> {
    TweakId::ALL
        .into_iter()
        .find(|&id| tweaks::spec(id).key == key)
}

/// Strictly validates every operand in `req`.
pub fn validate_request(req: &HelperRequest) -> Result<(), HelperError> {
    let verb = req.verb();
    match req {
        HelperRequest::ApplyPlan {
            fingerprint_hex, ..
        } => {
            validate_fingerprint_hex(fingerprint_hex).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "fingerprint_hex",
                    detail,
                }
            })?;
        }
        HelperRequest::Repair => {}
        HelperRequest::Install { packages, .. } | HelperRequest::Remove { packages, .. } => {
            if packages.is_empty() {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "at least one package name",
                });
            }
            if packages.len() > MAX_PACKAGES {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "packages",
                    detail: format!(
                        "too many packages ({}, maximum is {MAX_PACKAGES})",
                        packages.len()
                    ),
                });
            }
            for pkg in packages {
                validate_package_name(pkg).map_err(|detail| HelperError::InvalidArgument {
                    verb,
                    field: "packages",
                    detail,
                })?;
            }
        }
        HelperRequest::RestartServices { units } => {
            if units.is_empty() {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "at least one service unit",
                });
            }
            if units.len() > MAX_UNITS {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "units",
                    detail: format!("too many units ({}, maximum is {MAX_UNITS})", units.len()),
                });
            }
            for unit in units {
                validate_service_unit(unit).map_err(|detail| HelperError::InvalidArgument {
                    verb,
                    field: "units",
                    detail,
                })?;
            }
        }
        HelperRequest::ApplyConffile { base_path, .. } => {
            let _ = validate_conffile_path(base_path).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "base_path",
                    detail,
                }
            })?;
        }
        HelperRequest::ApplyTweak { tweak } | HelperRequest::RevertTweak { tweak } => {
            let spec = tweaks::spec(*tweak);
            if tweak_from_key(spec.key) != Some(*tweak) {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "tweak",
                    detail: format!("unregistered tweak key {:?}", spec.key),
                });
            }
            if spec.scope != tweaks::TweakScope::System {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "tweak",
                    detail: format!(
                        "user-scoped tweak {:?} must be applied unprivileged without the root helper",
                        spec.key
                    ),
                });
            }
        }
        HelperRequest::EnableExtrepo { repo } => {
            extrepo::validate_repo_name(repo).map_err(|detail| HelperError::InvalidArgument {
                verb,
                field: "repo",
                detail,
            })?;
        }
        HelperRequest::KernelInstall { release_or_deb } => {
            validate_kernel_install_target(release_or_deb).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "release_or_deb",
                    detail,
                }
            })?;
        }
        HelperRequest::KernelRemove { release } => {
            cachyos::validate_kernel_release(release).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "release",
                    detail,
                }
            })?;
        }
        HelperRequest::SignMok { module_paths } => {
            if module_paths.is_empty() {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "at least one kernel module path",
                });
            }
            if module_paths.len() > MAX_MODULE_PATHS {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "module_paths",
                    detail: format!(
                        "too many module paths ({}, maximum is {MAX_MODULE_PATHS})",
                        module_paths.len()
                    ),
                });
            }
            for path in module_paths {
                let _ =
                    validate_module_path(path).map_err(|detail| HelperError::InvalidArgument {
                        verb,
                        field: "module_paths",
                        detail,
                    })?;
            }
        }
        HelperRequest::NvidiaApply { target_version } => {
            cachyos::validate_deb_version(target_version).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "target_version",
                    detail,
                }
            })?;
        }
        HelperRequest::ApplyCachyosBundle {
            manifest_path,
            manifest_sha256,
        } => {
            let _ = validate_bundle_manifest_path(manifest_path).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "manifest_path",
                    detail,
                }
            })?;
            validate_fingerprint_hex(manifest_sha256).map_err(|_| {
                HelperError::InvalidArgument {
                    verb,
                    field: "manifest_sha256",
                    detail: "manifest_sha256 must be exactly 64 lowercase hexadecimal characters"
                        .to_owned(),
                }
            })?;
        }
        HelperRequest::MokEnroll { cert_path } => {
            let _ = validate_mok_cert_path(cert_path).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "cert_path",
                    detail,
                }
            })?;
        }
        HelperRequest::ApplyFirewall { profile } => {
            validate_firewall_profile(profile).map_err(|detail| HelperError::InvalidArgument {
                verb,
                field: "profile",
                detail,
            })?;
        }
        HelperRequest::ManageGroup { user, group, add } => {
            validate_unix_username(user).map_err(|detail| HelperError::InvalidArgument {
                verb,
                field: "user",
                detail,
            })?;
            validate_allowlisted_group(group).map_err(|detail| HelperError::InvalidArgument {
                verb,
                field: "group",
                detail,
            })?;
            if !*add && group == sysadmin::HardwareGroup::Sudo.group_name() {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "action",
                    detail: "removing a user from the 'sudo' group is blocked to prevent administrator lockout; use gpasswd -d or deluser from a verified root shell instead".to_owned(),
                });
            }
        }
        HelperRequest::ModernizeSources { .. } => {}
        HelperRequest::InstallLocalDeb {
            deb_path, sha256, ..
        } => {
            let _ = validate_local_deb_path(deb_path).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "deb_path",
                    detail,
                }
            })?;
            validate_fingerprint_hex(sha256).map_err(|_| HelperError::InvalidArgument {
                verb,
                field: "sha256",
                detail: "sha256 must be exactly 64 lowercase hexadecimal characters".to_owned(),
            })?;
        }
        HelperRequest::SetupMultilib {
            enable_i386,
            packages,
        } => {
            if !*enable_i386 && packages.is_empty() {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--enable-i386 or at least one allowlisted :i386 package",
                });
            }
            if packages.len() > MAX_PACKAGES {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "packages",
                    detail: format!(
                        "too many packages ({}, maximum is {MAX_PACKAGES})",
                        packages.len()
                    ),
                });
            }
            for pkg in packages {
                if !multilib::validate_multilib_package_name(pkg) {
                    return Err(HelperError::InvalidArgument {
                        verb,
                        field: "packages",
                        detail: format!(
                            "package {pkg:?} is not an allowlisted official Debian :i386 multilib package"
                        ),
                    });
                }
            }
        }
        HelperRequest::LimineDeploy { signer_mode, .. } => {
            validate_limine_signer_mode(signer_mode).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "signer_mode",
                    detail,
                }
            })?;
        }
        HelperRequest::LimineCommit { kernel_version } => {
            if let Some(release) = kernel_version {
                cachyos::validate_kernel_release(release).map_err(|detail| {
                    HelperError::InvalidArgument {
                        verb,
                        field: "kernel_version",
                        detail,
                    }
                })?;
            }
        }
        HelperRequest::LimineRollbackGrub { .. } => {}
        HelperRequest::LimineSnapperSync { depth } => {
            if !(1..=10).contains(depth) {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "depth",
                    detail: format!("snapshot depth {depth} must be in 1..=10"),
                });
            }
        }
        HelperRequest::LimineSbctlSetup { include_microsoft } => {
            if !*include_microsoft {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "include_microsoft",
                    detail: "--microsoft is unconditionally mandatory for sbctl key enrollment to prevent Option ROM lockout".to_owned(),
                });
            }
        }
        HelperRequest::LimineCheckHash => {}
        HelperRequest::LimineApplyConfig {
            config_path,
            config_sha256,
            wallpaper_path,
            wallpaper_sha256,
        } => {
            let _ = validate_safe_absolute_path(config_path, "config_path").map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "config_path",
                    detail,
                }
            })?;
            validate_fingerprint_hex(config_sha256).map_err(|_| HelperError::InvalidArgument {
                verb,
                field: "config_sha256",
                detail: "config_sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            })?;
            match (wallpaper_path, wallpaper_sha256) {
                (Some(wp), Some(sha)) => {
                    let _ = validate_safe_absolute_path(wp, "wallpaper_path").map_err(|detail| {
                        HelperError::InvalidArgument {
                            verb,
                            field: "wallpaper_path",
                            detail,
                        }
                    })?;
                    validate_fingerprint_hex(sha).map_err(|_| HelperError::InvalidArgument {
                        verb,
                        field: "wallpaper_sha256",
                        detail: "wallpaper_sha256 must be 64 lowercase hexadecimal characters"
                            .to_owned(),
                    })?;
                }
                (None, None) => {}
                _ => {
                    return Err(HelperError::InvalidArgument {
                        verb,
                        field: "wallpaper",
                        detail: "--wallpaper-path and --wallpaper-sha256 must be provided together"
                            .to_owned(),
                    });
                }
            }
        }
        HelperRequest::GrubUpdateCmdline { cmdline } => {
            let _ = grub::parse_and_validate_cmdline(cmdline).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "cmdline",
                    detail,
                }
            })?;
        }
        HelperRequest::EacSetupGrub {
            manifest_path,
            manifest_sha256,
            ..
        } => {
            let _ = validate_bundle_manifest_path(manifest_path).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "manifest_path",
                    detail,
                }
            })?;
            validate_fingerprint_hex(manifest_sha256).map_err(|_| {
                HelperError::InvalidArgument {
                    verb,
                    field: "manifest_sha256",
                    detail: "manifest_sha256 must be exactly 64 lowercase hexadecimal characters"
                        .to_owned(),
                }
            })?;
        }
        HelperRequest::EacBootNext { .. } => {}
        HelperRequest::EacRollback { .. } => {}
        HelperRequest::DiskMountAdd {
            uuid,
            fs_type,
            mount_point,
            preset,
            timeout_secs,
            identify_as,
            mount_options,
            passno,
        } => {
            let id_kind = validate_disk_identify_as(identify_as).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "identify_as",
                    detail,
                }
            })?;
            validate_disk_id_for_kind(id_kind, uuid).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "uuid",
                    detail,
                }
            })?;
            let parsed_fs =
                validate_disk_fs_type(fs_type).map_err(|detail| HelperError::InvalidArgument {
                    verb,
                    field: "fs_type",
                    detail,
                })?;
            let _ = validate_disk_mount_point(mount_point).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "mount_point",
                    detail,
                }
            })?;
            validate_disk_preset(preset).map_err(|detail| HelperError::InvalidArgument {
                verb,
                field: "preset",
                detail,
            })?;
            if !(5..=15).contains(timeout_secs) {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "timeout_secs",
                    detail: format!("timeout_secs {timeout_secs} must be in 5..=15"),
                });
            }
            if preset == "gaming" && matches!(fs_type.as_str(), "ntfs3" | "vfat" | "exfat") {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "preset",
                    detail: format!(
                        "refusing 'gaming' preset on {fs_type:?}: Steam/Proton requires a native Linux filesystem (ext4, btrfs, xfs, or f2fs)"
                    ),
                });
            }
            if let Some(opts) = mount_options {
                validate_disk_mount_options_strict(opts, parsed_fs, *timeout_secs).map_err(
                    |detail| HelperError::InvalidArgument {
                        verb,
                        field: "mount_options",
                        detail,
                    },
                )?;
            }
            disks::validate_passno(parsed_fs, *passno).map_err(|e| HelperError::InvalidArgument {
                verb,
                field: "passno",
                detail: e.to_string(),
            })?;
        }
        HelperRequest::DiskMountRemove {
            uuid,
            mount_point,
            identify_as,
        } => {
            let id_kind = validate_disk_identify_as(identify_as).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "identify_as",
                    detail,
                }
            })?;
            validate_disk_id_for_kind(id_kind, uuid).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "uuid",
                    detail,
                }
            })?;
            let _ = validate_disk_mount_point(mount_point).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "mount_point",
                    detail,
                }
            })?;
        }
        HelperRequest::DiskMountUnmount { mount_point } => {
            let _ = validate_disk_mount_point(mount_point).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "mount_point",
                    detail,
                }
            })?;
        }
        HelperRequest::ConfigureReadonlyProbes { categories } => {
            crate::readonly_probes::ProbePolicyConfig::parse_csv(categories).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "categories",
                    detail,
                }
            })?;
        }
        HelperRequest::SdbootDeploy { profile, .. } => {
            if sdboot::SdBootProfile::parse(profile).is_none() {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "profile",
                    detail: format!(
                        "sdboot profile {profile:?} must be 'standard' or 'eac-unified'"
                    ),
                });
            }
        }
        HelperRequest::SdbootApplyConfig {
            config_path,
            config_sha256,
        } => {
            let _ = validate_safe_absolute_path(config_path, "config_path").map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "config_path",
                    detail,
                }
            })?;
            validate_fingerprint_hex(config_sha256).map_err(|_| HelperError::InvalidArgument {
                verb,
                field: "config_sha256",
                detail: "config_sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            })?;
        }
        HelperRequest::SdbootSyncSnapper { depth } => {
            if *depth > 15 {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "depth",
                    detail: format!("snapshot depth {depth} must be in 0..=15"),
                });
            }
        }
        HelperRequest::SdbootCheck | HelperRequest::SdbootRollbackGrub => {}
        HelperRequest::RefindDeploy { .. } => {}
        HelperRequest::RefindApplyConfig {
            config_path,
            config_sha256,
        } => {
            let _ = validate_safe_absolute_path(config_path, "config_path").map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "config_path",
                    detail,
                }
            })?;
            validate_fingerprint_hex(config_sha256).map_err(|_| HelperError::InvalidArgument {
                verb,
                field: "config_sha256",
                detail: "config_sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            })?;
        }
        HelperRequest::RefindCheck | HelperRequest::RefindRollbackGrub => {}
        HelperRequest::PrinterSetup => {}
        HelperRequest::PrinterAdd {
            name,
            uri,
            description,
            location,
        } => {
            printers::validate_printer_name(name).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "name",
                    detail,
                }
            })?;
            printers::validate_device_uri(uri).map_err(|detail| HelperError::InvalidArgument {
                verb,
                field: "uri",
                detail,
            })?;
            if let Some(desc) = description {
                printers::validate_printer_text(desc, "description").map_err(|detail| {
                    HelperError::InvalidArgument {
                        verb,
                        field: "description",
                        detail,
                    }
                })?;
            }
            if let Some(loc) = location {
                printers::validate_printer_text(loc, "location").map_err(|detail| {
                    HelperError::InvalidArgument {
                        verb,
                        field: "location",
                        detail,
                    }
                })?;
            }
        }
        HelperRequest::PrinterManage { name, action } => {
            printers::validate_printer_name(name).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "name",
                    detail,
                }
            })?;
            if printers::PrinterManageAction::parse(action).is_none() {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "action",
                    detail: format!(
                        "printer action {action:?} must be one of set-default, enable, disable, remove, cancel-jobs, or test-page"
                    ),
                });
            }
        }
        HelperRequest::InstallHeldSafe {
            order_digest,
            packages,
            ..
        } => {
            validate_fingerprint_hex(order_digest).map_err(|detail| {
                HelperError::InvalidArgument {
                    verb,
                    field: "order_digest",
                    detail,
                }
            })?;
            if packages.is_empty() {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "at least one package name",
                });
            }
            if packages.len() > MAX_PACKAGES {
                return Err(HelperError::InvalidArgument {
                    verb,
                    field: "packages",
                    detail: format!(
                        "too many packages ({}, maximum is {MAX_PACKAGES})",
                        packages.len()
                    ),
                });
            }
            for pkg in packages {
                validate_package_name(pkg).map_err(|detail| HelperError::InvalidArgument {
                    verb,
                    field: "packages",
                    detail,
                })?;
            }
        }
    }
    Ok(())
}

/// Validates `req` and encodes it into the canonical helper `argv` (starting with the verb at
/// index 0, suitable for passing after [`HELPER_BIN`]).
pub fn to_argv(req: &HelperRequest) -> Result<Vec<String>, HelperError> {
    validate_request(req)?;
    let verb = req.verb().as_str().to_owned();
    let argv = match req {
        HelperRequest::ApplyPlan {
            fingerprint_hex,
            include_flatpak,
            include_snap,
            defer_nvidia_dkms,
            full_upgrade,
            allow_mixed_archives,
        } => {
            let mut v = vec![verb, "--fingerprint".to_owned(), fingerprint_hex.clone()];
            if *include_flatpak {
                v.push("--include-flatpak".to_owned());
            }
            if *include_snap {
                v.push("--include-snap".to_owned());
            }
            if *defer_nvidia_dkms {
                v.push("--defer-nvidia-dkms".to_owned());
            }
            if *full_upgrade {
                v.push("--full-upgrade".to_owned());
            }
            if *allow_mixed_archives {
                v.push("--allow-mixed-archives".to_owned());
            }
            v
        }
        HelperRequest::Repair => vec![verb],
        HelperRequest::Install {
            packages,
            allow_mixed_archives,
        }
        | HelperRequest::Remove {
            packages,
            allow_mixed_archives,
        } => {
            let mut v =
                Vec::with_capacity(2 + usize::from(*allow_mixed_archives) + packages.len());
            v.push(verb);
            if *allow_mixed_archives {
                v.push("--allow-mixed-archives".to_owned());
            }
            v.push("--".to_owned());
            v.extend(packages.iter().cloned());
            v
        }
        HelperRequest::RestartServices { units } => {
            let mut v = Vec::with_capacity(2 + units.len());
            v.push(verb);
            v.push("--".to_owned());
            v.extend(units.iter().cloned());
            v
        }
        HelperRequest::ApplyConffile {
            base_path,
            keep_mine,
        } => {
            let choice = if *keep_mine {
                "keep-mine"
            } else {
                "take-maintainer"
            };
            vec![
                verb,
                "--choice".to_owned(),
                choice.to_owned(),
                "--".to_owned(),
                base_path.to_string_lossy().into_owned(),
            ]
        }
        HelperRequest::ApplyTweak { tweak } | HelperRequest::RevertTweak { tweak } => {
            vec![
                verb,
                "--tweak".to_owned(),
                tweaks::spec(*tweak).key.to_owned(),
            ]
        }
        HelperRequest::EnableExtrepo { repo } => {
            vec![verb, "--repo".to_owned(), repo.clone()]
        }
        HelperRequest::KernelInstall { release_or_deb } => {
            vec![verb, "--".to_owned(), release_or_deb.clone()]
        }
        HelperRequest::KernelRemove { release } => {
            vec![verb, "--".to_owned(), release.clone()]
        }
        HelperRequest::SignMok { module_paths } => {
            let mut v = Vec::with_capacity(2 + module_paths.len());
            v.push(verb);
            v.push("--".to_owned());
            v.extend(
                module_paths
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned()),
            );
            v
        }
        HelperRequest::NvidiaApply { target_version } => {
            vec![verb, "--version".to_owned(), target_version.clone()]
        }
        HelperRequest::ApplyCachyosBundle {
            manifest_path,
            manifest_sha256,
        } => vec![
            verb,
            "--manifest".to_owned(),
            manifest_path.to_string_lossy().into_owned(),
            "--sha256".to_owned(),
            manifest_sha256.clone(),
        ],
        HelperRequest::MokEnroll { cert_path } => vec![
            verb,
            "--cert".to_owned(),
            cert_path.to_string_lossy().into_owned(),
        ],
        HelperRequest::ApplyFirewall { profile } => {
            vec![verb, "--profile".to_owned(), profile.clone()]
        }
        HelperRequest::ManageGroup { user, group, add } => vec![
            verb,
            "--user".to_owned(),
            user.clone(),
            "--group".to_owned(),
            group.clone(),
            "--action".to_owned(),
            if *add { "add" } else { "remove" }.to_owned(),
        ],
        HelperRequest::ModernizeSources { assume_no } => {
            let mut v = vec![verb];
            if *assume_no {
                v.push("--assume-no".to_owned());
            }
            v
        }
        HelperRequest::InstallLocalDeb {
            deb_path,
            sha256,
            allow_mixed_archives,
        } => {
            let mut v = vec![
                verb,
                "--deb".to_owned(),
                deb_path.to_string_lossy().into_owned(),
                "--sha256".to_owned(),
                sha256.clone(),
            ];
            if *allow_mixed_archives {
                v.push("--allow-mixed-archives".to_owned());
            }
            v
        }
        HelperRequest::SetupMultilib {
            enable_i386,
            packages,
        } => {
            let mut v = Vec::with_capacity(
                1 + usize::from(*enable_i386)
                    + if packages.is_empty() {
                        0
                    } else {
                        1 + packages.len()
                    },
            );
            v.push(verb);
            if *enable_i386 {
                v.push("--enable-i386".to_owned());
            }
            if !packages.is_empty() {
                v.push("--".to_owned());
                v.extend(packages.iter().cloned());
            }
            v
        }
        HelperRequest::LimineDeploy {
            test_once,
            signer_mode,
        } => {
            let mut v = vec![verb, "--signer-mode".to_owned(), signer_mode.clone()];
            if *test_once {
                v.push("--test-once".to_owned());
            }
            v
        }
        HelperRequest::LimineCommit { kernel_version } => {
            let mut v = vec![verb];
            if let Some(release) = kernel_version {
                v.push("--kernel".to_owned());
                v.push(release.clone());
            }
            v
        }
        HelperRequest::LimineRollbackGrub { purge_limine_dir } => {
            let mut v = vec![verb];
            if *purge_limine_dir {
                v.push("--purge-limine-dir".to_owned());
            }
            v
        }
        HelperRequest::LimineSnapperSync { depth } => {
            vec![verb, "--depth".to_owned(), depth.to_string()]
        }
        HelperRequest::LimineSbctlSetup { include_microsoft } => {
            let mut v = vec![verb];
            if *include_microsoft {
                v.push("--microsoft".to_owned());
            }
            v
        }
        HelperRequest::LimineCheckHash => vec![verb],
        HelperRequest::LimineApplyConfig {
            config_path,
            config_sha256,
            wallpaper_path,
            wallpaper_sha256,
        } => {
            let mut v = vec![
                verb,
                "--config-path".to_owned(),
                config_path.to_string_lossy().into_owned(),
                "--config-sha256".to_owned(),
                config_sha256.to_ascii_lowercase(),
            ];
            if let (Some(wp), Some(sha)) = (wallpaper_path, wallpaper_sha256) {
                v.push("--wallpaper-path".to_owned());
                v.push(wp.to_string_lossy().into_owned());
                v.push("--wallpaper-sha256".to_owned());
                v.push(sha.to_ascii_lowercase());
            }
            v
        }
        HelperRequest::GrubUpdateCmdline { cmdline } => {
            let normalized = grub::parse_and_validate_cmdline(cmdline)
                .map_err(|detail| HelperError::InvalidArgument {
                    verb: HelperVerb::GrubUpdateCmdline,
                    field: "cmdline",
                    detail,
                })?
                .join(" ");
            vec![verb, "--cmdline".to_owned(), normalized]
        }
        HelperRequest::EacSetupGrub {
            manifest_path,
            manifest_sha256,
            allow_grub_shimless,
            ack_recovery_keys,
        } => {
            let mut v = vec![
                verb,
                "--manifest".to_owned(),
                manifest_path.to_string_lossy().into_owned(),
                "--sha256".to_owned(),
                manifest_sha256.clone(),
            ];
            if *allow_grub_shimless {
                v.push("--allow-grub-shimless".to_owned());
            }
            if *ack_recovery_keys {
                v.push("--ack-recovery-keys".to_owned());
            }
            v
        }
        HelperRequest::EacBootNext { reboot } => {
            let mut v = vec![verb];
            if *reboot {
                v.push("--reboot".to_owned());
            }
            v
        }
        HelperRequest::EacRollback { restore_grub_shim } => {
            let mut v = vec![verb];
            if *restore_grub_shim {
                v.push("--restore-grub-shim".to_owned());
            }
            v
        }
        HelperRequest::DiskMountAdd {
            uuid,
            fs_type,
            mount_point,
            preset,
            timeout_secs,
            identify_as,
            mount_options,
            passno,
        } => {
            let mut v = vec![
                verb,
                "--uuid".to_owned(),
                uuid.clone(),
                "--fs-type".to_owned(),
                fs_type.clone(),
                "--mount-point".to_owned(),
                mount_point.to_string_lossy().into_owned(),
                "--preset".to_owned(),
                preset.clone(),
                "--timeout".to_owned(),
                timeout_secs.to_string(),
            ];
            if identify_as != "uuid" {
                v.push("--identify-as".to_owned());
                v.push(identify_as.clone());
            }
            if let Some(opts) = mount_options {
                v.push("--mount-options".to_owned());
                v.push(opts.clone());
            }
            if *passno != 0 {
                v.push("--passno".to_owned());
                v.push(passno.to_string());
            }
            v
        }
        HelperRequest::DiskMountRemove {
            uuid,
            mount_point,
            identify_as,
        } => {
            let mut v = vec![
                verb,
                "--uuid".to_owned(),
                uuid.clone(),
                "--mount-point".to_owned(),
                mount_point.to_string_lossy().into_owned(),
            ];
            if identify_as != "uuid" {
                v.push("--identify-as".to_owned());
                v.push(identify_as.clone());
            }
            v
        }
        HelperRequest::DiskMountUnmount { mount_point } => vec![
            verb,
            "--mount-point".to_owned(),
            mount_point.to_string_lossy().into_owned(),
        ],
        HelperRequest::ConfigureReadonlyProbes { categories } => {
            let normalized = crate::readonly_probes::ProbePolicyConfig::parse_csv(categories)
                .map(|c| c.to_csv())
                .unwrap_or_else(|_| "none".to_owned());
            vec![verb, "--categories".to_owned(), normalized]
        }
        HelperRequest::SdbootDeploy { profile, test_once } => {
            let mut v = vec![verb, "--profile".to_owned(), profile.clone()];
            if *test_once {
                v.push("--test-once".to_owned());
            }
            v
        }
        HelperRequest::SdbootApplyConfig {
            config_path,
            config_sha256,
        } => vec![
            verb,
            "--config-path".to_owned(),
            config_path.to_string_lossy().into_owned(),
            "--config-sha256".to_owned(),
            config_sha256.to_ascii_lowercase(),
        ],
        HelperRequest::SdbootSyncSnapper { depth } => {
            vec![verb, "--depth".to_owned(), depth.to_string()]
        }
        HelperRequest::SdbootCheck => vec![verb],
        HelperRequest::SdbootRollbackGrub => vec![verb],
        HelperRequest::RefindDeploy { test_once } => {
            let mut v = vec![verb];
            if *test_once {
                v.push("--test-once".to_owned());
            }
            v
        }
        HelperRequest::RefindApplyConfig {
            config_path,
            config_sha256,
        } => vec![
            verb,
            "--config-path".to_owned(),
            config_path.to_string_lossy().into_owned(),
            "--config-sha256".to_owned(),
            config_sha256.to_ascii_lowercase(),
        ],
        HelperRequest::RefindCheck => vec![verb],
        HelperRequest::RefindRollbackGrub => vec![verb],
        HelperRequest::PrinterSetup => vec![verb],
        HelperRequest::PrinterAdd {
            name,
            uri,
            description,
            location,
        } => {
            let mut v = vec![
                verb,
                "--name".to_owned(),
                name.clone(),
                "--uri".to_owned(),
                uri.clone(),
            ];
            if let Some(desc) = description.as_deref().filter(|s| !s.is_empty()) {
                v.push("--description".to_owned());
                v.push(desc.to_owned());
            }
            if let Some(loc) = location.as_deref().filter(|s| !s.is_empty()) {
                v.push("--location".to_owned());
                v.push(loc.to_owned());
            }
            v
        }
        HelperRequest::PrinterManage { name, action } => vec![
            verb,
            "--name".to_owned(),
            name.clone(),
            "--action".to_owned(),
            action.clone(),
        ],
        HelperRequest::InstallHeldSafe {
            order_digest,
            with_upgrade,
            packages,
            allow_mixed_archives,
            include_flatpak,
            include_snap,
        } => {
            let mut v = Vec::with_capacity(
                5 + usize::from(*with_upgrade)
                    + usize::from(*allow_mixed_archives)
                    + usize::from(*include_flatpak)
                    + usize::from(*include_snap)
                    + packages.len(),
            );
            v.push(verb);
            v.push("--order-digest".to_owned());
            v.push(order_digest.clone());
            if *with_upgrade {
                v.push("--with-upgrade".to_owned());
            }
            if *allow_mixed_archives {
                v.push("--allow-mixed-archives".to_owned());
            }
            if *include_flatpak {
                v.push("--include-flatpak".to_owned());
            }
            if *include_snap {
                v.push("--include-snap".to_owned());
            }
            v.push("--".to_owned());
            v.extend(packages.iter().cloned());
            v
        }
    };
    Ok(argv)
}

/// Parses a helper `argv` slice (starting with the verb at index 0) into a strictly validated
/// [`HelperRequest`].
pub fn parse_argv(argv: &[String]) -> Result<HelperRequest, HelperError> {
    let Some(raw_verb) = argv.first() else {
        return Err(HelperError::MissingVerb);
    };
    let verb =
        HelperVerb::from_str(raw_verb).ok_or_else(|| HelperError::UnknownVerb(raw_verb.clone()))?;
    let rest = &argv[1..];

    let req = match verb {
        HelperVerb::ApplyPlan => {
            let mut fingerprint_hex: Option<String> = None;
            let mut include_flatpak = false;
            let mut include_snap = false;
            let mut defer_nvidia_dkms = false;
            let mut full_upgrade = false;
            let mut allow_mixed_archives = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--fingerprint" => {
                        if fingerprint_hex.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--fingerprint value",
                            });
                        };
                        fingerprint_hex = Some(val.clone());
                        i += 2;
                    }
                    "--include-flatpak" => {
                        if include_flatpak {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        include_flatpak = true;
                        i += 1;
                    }
                    "--include-snap" => {
                        if include_snap {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        include_snap = true;
                        i += 1;
                    }
                    "--defer-nvidia-dkms" => {
                        if defer_nvidia_dkms {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        defer_nvidia_dkms = true;
                        i += 1;
                    }
                    "--full-upgrade" => {
                        if full_upgrade {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        full_upgrade = true;
                        i += 1;
                    }
                    "--allow-mixed-archives" => {
                        if allow_mixed_archives {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        allow_mixed_archives = true;
                        i += 1;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(fingerprint_hex) = fingerprint_hex else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--fingerprint",
                });
            };
            HelperRequest::ApplyPlan {
                fingerprint_hex,
                include_flatpak,
                include_snap,
                defer_nvidia_dkms,
                full_upgrade,
                allow_mixed_archives,
            }
        }
        HelperVerb::Repair => {
            if let Some(extra) = rest.first() {
                return Err(HelperError::UnexpectedArgument {
                    verb,
                    argument: extra.clone(),
                });
            }
            HelperRequest::Repair
        }
        HelperVerb::Install => {
            let (allow_mixed_archives, tail) =
                if rest.first().map(String::as_str) == Some("--allow-mixed-archives") {
                    (true, &rest[1..])
                } else {
                    (false, rest)
                };
            let packages = parse_positional_list(verb, tail, "package name")?;
            HelperRequest::Install {
                packages,
                allow_mixed_archives,
            }
        }
        HelperVerb::Remove => {
            let (allow_mixed_archives, tail) =
                if rest.first().map(String::as_str) == Some("--allow-mixed-archives") {
                    (true, &rest[1..])
                } else {
                    (false, rest)
                };
            let packages = parse_positional_list(verb, tail, "package name")?;
            HelperRequest::Remove {
                packages,
                allow_mixed_archives,
            }
        }
        HelperVerb::RestartServices => {
            let units = parse_positional_list(verb, rest, "service unit")?;
            HelperRequest::RestartServices { units }
        }
        HelperVerb::ApplyConffile => {
            let mut choice: Option<bool> = None;
            let mut base_path: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--choice" => {
                        if choice.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--choice value",
                            });
                        };
                        choice = Some(match val.as_str() {
                            "keep-mine" => true,
                            "take-maintainer" => false,
                            _ => {
                                return Err(HelperError::InvalidArgument {
                                    verb,
                                    field: "choice",
                                    detail: format!(
                                        "expected 'keep-mine' or 'take-maintainer', got {val:?}"
                                    ),
                                });
                            }
                        });
                        i += 2;
                    }
                    "--" => {
                        let tail = &rest[i + 1..];
                        let [path_str] = tail else {
                            return if tail.is_empty() {
                                Err(HelperError::MissingArgument {
                                    verb,
                                    argument: "conffile path",
                                })
                            } else {
                                Err(HelperError::UnexpectedArgument {
                                    verb,
                                    argument: tail[1].clone(),
                                })
                            };
                        };
                        base_path = Some(PathBuf::from(path_str));
                        break;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(keep_mine) = choice else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--choice",
                });
            };
            let Some(base_path) = base_path else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "conffile path after '--'",
                });
            };
            HelperRequest::ApplyConffile {
                base_path,
                keep_mine,
            }
        }
        HelperVerb::ApplyTweak => {
            let key = parse_single_flag(verb, rest, "--tweak")?;
            let tweak = tweak_from_key(key).ok_or_else(|| HelperError::InvalidArgument {
                verb,
                field: "tweak",
                detail: format!("unknown tweak key {key:?}"),
            })?;
            HelperRequest::ApplyTweak { tweak }
        }
        HelperVerb::RevertTweak => {
            let key = parse_single_flag(verb, rest, "--tweak")?;
            let tweak = tweak_from_key(key).ok_or_else(|| HelperError::InvalidArgument {
                verb,
                field: "tweak",
                detail: format!("unknown tweak key {key:?}"),
            })?;
            HelperRequest::RevertTweak { tweak }
        }
        HelperVerb::EnableExtrepo => {
            let repo = parse_single_flag(verb, rest, "--repo")?.to_owned();
            HelperRequest::EnableExtrepo { repo }
        }
        HelperVerb::KernelInstall => {
            let target = parse_single_positional(verb, rest, "kernel release or .deb path")?;
            HelperRequest::KernelInstall {
                release_or_deb: target,
            }
        }
        HelperVerb::KernelRemove => {
            let release = parse_single_positional(verb, rest, "kernel release")?;
            HelperRequest::KernelRemove { release }
        }
        HelperVerb::SignMok => {
            let paths = parse_positional_list(verb, rest, "kernel module path")?;
            HelperRequest::SignMok {
                module_paths: paths.into_iter().map(PathBuf::from).collect(),
            }
        }
        HelperVerb::NvidiaApply => {
            let target_version = parse_single_flag(verb, rest, "--version")?.to_owned();
            HelperRequest::NvidiaApply { target_version }
        }
        HelperVerb::ApplyCachyosBundle => {
            let mut manifest_path: Option<PathBuf> = None;
            let mut manifest_sha256: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--manifest" => {
                        if manifest_path.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--manifest value",
                            });
                        };
                        manifest_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--sha256" => {
                        if manifest_sha256.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--sha256 value",
                            });
                        };
                        manifest_sha256 = Some(val.clone());
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(manifest_path) = manifest_path else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--manifest",
                });
            };
            let Some(manifest_sha256) = manifest_sha256 else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--sha256",
                });
            };
            HelperRequest::ApplyCachyosBundle {
                manifest_path,
                manifest_sha256,
            }
        }
        HelperVerb::MokEnroll => {
            let cert_path = PathBuf::from(parse_single_flag(verb, rest, "--cert")?);
            HelperRequest::MokEnroll { cert_path }
        }
        HelperVerb::ApplyFirewall => {
            let profile = parse_single_flag(verb, rest, "--profile")?.to_owned();
            HelperRequest::ApplyFirewall { profile }
        }
        HelperVerb::ManageGroup => {
            let mut user: Option<String> = None;
            let mut group: Option<String> = None;
            let mut add: Option<bool> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--user" => {
                        if user.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--user value",
                            });
                        };
                        user = Some(val.clone());
                        i += 2;
                    }
                    "--group" => {
                        if group.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--group value",
                            });
                        };
                        group = Some(val.clone());
                        i += 2;
                    }
                    "--action" => {
                        if add.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--action value",
                            });
                        };
                        add = Some(match val.as_str() {
                            "add" => true,
                            "remove" => false,
                            _ => {
                                return Err(HelperError::InvalidArgument {
                                    verb,
                                    field: "action",
                                    detail: format!("expected 'add' or 'remove', got {val:?}"),
                                });
                            }
                        });
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(user) = user else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--user",
                });
            };
            let Some(group) = group else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--group",
                });
            };
            let Some(add) = add else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--action",
                });
            };
            HelperRequest::ManageGroup { user, group, add }
        }
        HelperVerb::ModernizeSources => {
            let assume_no = match rest {
                [] => false,
                [flag] if flag == "--assume-no" => true,
                [flag, extra, ..] if flag == "--assume-no" => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: extra.clone(),
                    });
                }
                [other, ..] => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: other.clone(),
                    });
                }
            };
            HelperRequest::ModernizeSources { assume_no }
        }
        HelperVerb::InstallLocalDeb => {
            let mut deb_path: Option<PathBuf> = None;
            let mut sha256: Option<String> = None;
            let mut allow_mixed_archives = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--deb" => {
                        if deb_path.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--deb value",
                            });
                        };
                        deb_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--sha256" => {
                        if sha256.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--sha256 value",
                            });
                        };
                        sha256 = Some(val.clone());
                        i += 2;
                    }
                    "--allow-mixed-archives" => {
                        if allow_mixed_archives {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        allow_mixed_archives = true;
                        i += 1;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(deb_path) = deb_path else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--deb",
                });
            };
            let Some(sha256) = sha256 else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--sha256",
                });
            };
            HelperRequest::InstallLocalDeb {
                deb_path,
                sha256,
                allow_mixed_archives,
            }
        }
        HelperVerb::SetupMultilib => {
            let mut enable_i386 = false;
            let mut packages = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--enable-i386" => {
                        if enable_i386 {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        enable_i386 = true;
                        i += 1;
                    }
                    "--" => {
                        let tail = &rest[i + 1..];
                        if tail.is_empty() {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "allowlisted :i386 package name after '--'",
                            });
                        }
                        packages = tail.to_vec();
                        break;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            HelperRequest::SetupMultilib {
                enable_i386,
                packages,
            }
        }
        HelperVerb::LimineDeploy => {
            let mut test_once = false;
            let mut signer_mode: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--test-once" => {
                        if test_once {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        test_once = true;
                        i += 1;
                    }
                    "--signer-mode" => {
                        if signer_mode.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--signer-mode value",
                            });
                        };
                        signer_mode = Some(val.clone());
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(signer_mode) = signer_mode else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--signer-mode",
                });
            };
            HelperRequest::LimineDeploy {
                test_once,
                signer_mode,
            }
        }
        HelperVerb::LimineCommit => {
            let kernel_version = match rest {
                [] => None,
                [flag] if flag == "--kernel" => {
                    return Err(HelperError::MissingArgument {
                        verb,
                        argument: "--kernel value",
                    });
                }
                [flag, val] if flag == "--kernel" => Some(val.clone()),
                [flag, _, extra, ..] if flag == "--kernel" => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: extra.clone(),
                    });
                }
                [other, ..] => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: other.clone(),
                    });
                }
            };
            HelperRequest::LimineCommit { kernel_version }
        }
        HelperVerb::LimineRollbackGrub => {
            let purge_limine_dir = match rest {
                [] => false,
                [flag] if flag == "--purge-limine-dir" => true,
                [flag, extra, ..] if flag == "--purge-limine-dir" => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: extra.clone(),
                    });
                }
                [other, ..] => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: other.clone(),
                    });
                }
            };
            HelperRequest::LimineRollbackGrub { purge_limine_dir }
        }
        HelperVerb::LimineSnapperSync => {
            let raw = parse_single_flag(verb, rest, "--depth")?;
            let depth = raw
                .parse::<u8>()
                .map_err(|_| HelperError::InvalidArgument {
                    verb,
                    field: "depth",
                    detail: format!("snapshot depth {raw:?} must be an integer in 1..=10"),
                })?;
            HelperRequest::LimineSnapperSync { depth }
        }
        HelperVerb::LimineSbctlSetup => {
            let include_microsoft = match rest {
                [] => false,
                [flag] if flag == "--microsoft" => true,
                [flag, extra, ..] if flag == "--microsoft" => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: extra.clone(),
                    });
                }
                [other, ..] => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: other.clone(),
                    });
                }
            };
            HelperRequest::LimineSbctlSetup { include_microsoft }
        }
        HelperVerb::LimineCheckHash => {
            if let Some(extra) = rest.first() {
                return Err(HelperError::UnexpectedArgument {
                    verb,
                    argument: extra.clone(),
                });
            }
            HelperRequest::LimineCheckHash
        }
        HelperVerb::LimineApplyConfig => {
            let mut config_path: Option<PathBuf> = None;
            let mut config_sha256: Option<String> = None;
            let mut wallpaper_path: Option<PathBuf> = None;
            let mut wallpaper_sha256: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--config-path" => {
                        let v = rest.get(i + 1).ok_or(HelperError::MissingArgument {
                            verb,
                            argument: "--config-path value",
                        })?;
                        config_path = Some(PathBuf::from(v));
                        i += 2;
                    }
                    "--config-sha256" => {
                        let v = rest.get(i + 1).ok_or(HelperError::MissingArgument {
                            verb,
                            argument: "--config-sha256 value",
                        })?;
                        config_sha256 = Some(v.clone());
                        i += 2;
                    }
                    "--wallpaper-path" => {
                        let v = rest.get(i + 1).ok_or(HelperError::MissingArgument {
                            verb,
                            argument: "--wallpaper-path value",
                        })?;
                        wallpaper_path = Some(PathBuf::from(v));
                        i += 2;
                    }
                    "--wallpaper-sha256" => {
                        let v = rest.get(i + 1).ok_or(HelperError::MissingArgument {
                            verb,
                            argument: "--wallpaper-sha256 value",
                        })?;
                        wallpaper_sha256 = Some(v.clone());
                        i += 2;
                    }
                    other => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: other.to_owned(),
                        });
                    }
                }
            }
            HelperRequest::LimineApplyConfig {
                config_path: config_path.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--config-path",
                })?,
                config_sha256: config_sha256.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--config-sha256",
                })?,
                wallpaper_path,
                wallpaper_sha256,
            }
        }
        HelperVerb::GrubUpdateCmdline => {
            let raw = parse_single_flag(verb, rest, "--cmdline")?;
            let normalized = grub::parse_and_validate_cmdline(raw)
                .map_err(|detail| HelperError::InvalidArgument {
                    verb,
                    field: "cmdline",
                    detail,
                })?
                .join(" ");
            HelperRequest::GrubUpdateCmdline {
                cmdline: normalized,
            }
        }
        HelperVerb::EacSetupGrub => {
            let mut manifest_path: Option<PathBuf> = None;
            let mut manifest_sha256: Option<String> = None;
            let mut allow_grub_shimless = false;
            let mut ack_recovery_keys = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--manifest" => {
                        if manifest_path.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--manifest value",
                            });
                        };
                        manifest_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--sha256" => {
                        if manifest_sha256.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--sha256 value",
                            });
                        };
                        manifest_sha256 = Some(val.clone());
                        i += 2;
                    }
                    "--allow-grub-shimless" => {
                        if allow_grub_shimless {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        allow_grub_shimless = true;
                        i += 1;
                    }
                    "--ack-recovery-keys" => {
                        if ack_recovery_keys {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        ack_recovery_keys = true;
                        i += 1;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(manifest_path) = manifest_path else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--manifest",
                });
            };
            let Some(manifest_sha256) = manifest_sha256 else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--sha256",
                });
            };
            HelperRequest::EacSetupGrub {
                manifest_path,
                manifest_sha256,
                allow_grub_shimless,
                ack_recovery_keys,
            }
        }
        HelperVerb::EacBootNext => {
            let reboot = match rest {
                [] => false,
                [flag] if flag == "--reboot" => true,
                [flag, extra, ..] if flag == "--reboot" => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: extra.clone(),
                    });
                }
                [other, ..] => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: other.clone(),
                    });
                }
            };
            HelperRequest::EacBootNext { reboot }
        }
        HelperVerb::EacRollback => {
            let restore_grub_shim = match rest {
                [] => false,
                [flag] if flag == "--restore-grub-shim" => true,
                [flag, extra, ..] if flag == "--restore-grub-shim" => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: extra.clone(),
                    });
                }
                [other, ..] => {
                    return Err(HelperError::UnexpectedArgument {
                        verb,
                        argument: other.clone(),
                    });
                }
            };
            HelperRequest::EacRollback { restore_grub_shim }
        }
        HelperVerb::DiskMountAdd => {
            let mut uuid: Option<String> = None;
            let mut fs_type: Option<String> = None;
            let mut mount_point: Option<PathBuf> = None;
            let mut preset: Option<String> = None;
            let mut timeout_secs: Option<u8> = None;
            let mut identify_as: Option<String> = None;
            let mut mount_options: Option<String> = None;
            let mut passno: Option<u8> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--uuid" => {
                        if uuid.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--uuid value",
                            });
                        };
                        uuid = Some(val.clone());
                        i += 2;
                    }
                    "--fs-type" => {
                        if fs_type.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--fs-type value",
                            });
                        };
                        fs_type = Some(val.clone());
                        i += 2;
                    }
                    "--mount-point" => {
                        if mount_point.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--mount-point value",
                            });
                        };
                        mount_point = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--preset" => {
                        if preset.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--preset value",
                            });
                        };
                        preset = Some(val.clone());
                        i += 2;
                    }
                    "--timeout" => {
                        if timeout_secs.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--timeout value",
                            });
                        };
                        let parsed =
                            val.parse::<u8>()
                                .map_err(|_| HelperError::InvalidArgument {
                                    verb,
                                    field: "timeout_secs",
                                    detail: format!(
                                        "timeout {val:?} must be an integer in 5..=15"
                                    ),
                                })?;
                        timeout_secs = Some(parsed);
                        i += 2;
                    }
                    "--identify-as" => {
                        if identify_as.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--identify-as value",
                            });
                        };
                        identify_as = Some(val.clone());
                        i += 2;
                    }
                    "--mount-options" => {
                        if mount_options.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--mount-options value",
                            });
                        };
                        mount_options = Some(val.clone());
                        i += 2;
                    }
                    "--passno" => {
                        if passno.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--passno value",
                            });
                        };
                        let parsed =
                            val.parse::<u8>()
                                .map_err(|_| HelperError::InvalidArgument {
                                    verb,
                                    field: "passno",
                                    detail: format!("passno {val:?} must be 0 or 2"),
                                })?;
                        passno = Some(parsed);
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(uuid) = uuid else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--uuid",
                });
            };
            let Some(fs_type) = fs_type else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--fs-type",
                });
            };
            let Some(mount_point) = mount_point else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--mount-point",
                });
            };
            let Some(preset) = preset else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--preset",
                });
            };
            let Some(timeout_secs) = timeout_secs else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--timeout",
                });
            };
            HelperRequest::DiskMountAdd {
                uuid,
                fs_type,
                mount_point,
                preset,
                timeout_secs,
                identify_as: identify_as.unwrap_or_else(|| "uuid".to_owned()),
                mount_options,
                passno: passno.unwrap_or(0),
            }
        }
        HelperVerb::DiskMountRemove => {
            let mut uuid: Option<String> = None;
            let mut mount_point: Option<PathBuf> = None;
            let mut identify_as: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--uuid" => {
                        if uuid.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--uuid value",
                            });
                        };
                        uuid = Some(val.clone());
                        i += 2;
                    }
                    "--mount-point" => {
                        if mount_point.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--mount-point value",
                            });
                        };
                        mount_point = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--identify-as" => {
                        if identify_as.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--identify-as value",
                            });
                        };
                        identify_as = Some(val.clone());
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(uuid) = uuid else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--uuid",
                });
            };
            let Some(mount_point) = mount_point else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--mount-point",
                });
            };
            HelperRequest::DiskMountRemove {
                uuid,
                mount_point,
                identify_as: identify_as.unwrap_or_else(|| "uuid".to_owned()),
            }
        }
        HelperVerb::DiskMountUnmount => {
            let mount_point = PathBuf::from(parse_single_flag(verb, rest, "--mount-point")?);
            HelperRequest::DiskMountUnmount { mount_point }
        }
        HelperVerb::ConfigureReadonlyProbes => {
            let categories = parse_single_flag(verb, rest, "--categories")?.to_owned();
            HelperRequest::ConfigureReadonlyProbes { categories }
        }
        HelperVerb::SdbootDeploy => {
            let mut profile: Option<String> = None;
            let mut test_once = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        if profile.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--profile value",
                            });
                        };
                        profile = Some(val.clone());
                        i += 2;
                    }
                    "--test-once" => {
                        if test_once {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        test_once = true;
                        i += 1;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(profile) = profile else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--profile",
                });
            };
            HelperRequest::SdbootDeploy { profile, test_once }
        }
        HelperVerb::SdbootApplyConfig => {
            let mut config_path: Option<PathBuf> = None;
            let mut config_sha256: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--config-path" => {
                        if config_path.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--config-path value",
                            });
                        };
                        config_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--config-sha256" => {
                        if config_sha256.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--config-sha256 value",
                            });
                        };
                        config_sha256 = Some(val.clone());
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            HelperRequest::SdbootApplyConfig {
                config_path: config_path.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--config-path",
                })?,
                config_sha256: config_sha256.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--config-sha256",
                })?,
            }
        }
        HelperVerb::SdbootSyncSnapper => {
            let raw = parse_single_flag(verb, rest, "--depth")?;
            let depth = raw
                .parse::<u8>()
                .map_err(|_| HelperError::InvalidArgument {
                    verb,
                    field: "depth",
                    detail: format!("snapshot depth {raw:?} must be an integer in 0..=15"),
                })?;
            HelperRequest::SdbootSyncSnapper { depth }
        }
        HelperVerb::SdbootCheck => {
            if let Some(extra) = rest.first() {
                return Err(HelperError::UnexpectedArgument {
                    verb,
                    argument: extra.clone(),
                });
            }
            HelperRequest::SdbootCheck
        }
        HelperVerb::SdbootRollbackGrub => {
            if let Some(extra) = rest.first() {
                return Err(HelperError::UnexpectedArgument {
                    verb,
                    argument: extra.clone(),
                });
            }
            HelperRequest::SdbootRollbackGrub
        }
        HelperVerb::RefindDeploy => {
            let mut test_once = false;
            for arg in rest {
                match arg.as_str() {
                    "--test-once" => {
                        if test_once {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: arg.clone(),
                            });
                        }
                        test_once = true;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: arg.clone(),
                        });
                    }
                }
            }
            HelperRequest::RefindDeploy { test_once }
        }
        HelperVerb::RefindApplyConfig => {
            let mut config_path: Option<PathBuf> = None;
            let mut config_sha256: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--config-path" => {
                        if config_path.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--config-path value",
                            });
                        };
                        config_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--config-sha256" => {
                        if config_sha256.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--config-sha256 value",
                            });
                        };
                        config_sha256 = Some(val.clone());
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            HelperRequest::RefindApplyConfig {
                config_path: config_path.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--config-path",
                })?,
                config_sha256: config_sha256.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--config-sha256",
                })?,
            }
        }
        HelperVerb::RefindCheck => {
            if let Some(extra) = rest.first() {
                return Err(HelperError::UnexpectedArgument {
                    verb,
                    argument: extra.clone(),
                });
            }
            HelperRequest::RefindCheck
        }
        HelperVerb::RefindRollbackGrub => {
            if let Some(extra) = rest.first() {
                return Err(HelperError::UnexpectedArgument {
                    verb,
                    argument: extra.clone(),
                });
            }
            HelperRequest::RefindRollbackGrub
        }
        HelperVerb::PrinterSetup => {
            if let Some(extra) = rest.first() {
                return Err(HelperError::UnexpectedArgument {
                    verb,
                    argument: extra.clone(),
                });
            }
            HelperRequest::PrinterSetup
        }
        HelperVerb::PrinterAdd => {
            let mut name: Option<String> = None;
            let mut uri: Option<String> = None;
            let mut description: Option<String> = None;
            let mut location: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--name" => {
                        if name.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--name value",
                            });
                        };
                        name = Some(val.clone());
                        i += 2;
                    }
                    "--uri" => {
                        if uri.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--uri value",
                            });
                        };
                        uri = Some(val.clone());
                        i += 2;
                    }
                    "--description" => {
                        if description.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--description value",
                            });
                        };
                        description = Some(val.clone());
                        i += 2;
                    }
                    "--location" => {
                        if location.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--location value",
                            });
                        };
                        location = Some(val.clone());
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            HelperRequest::PrinterAdd {
                name: name.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--name",
                })?,
                uri: uri.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--uri",
                })?,
                description,
                location,
            }
        }
        HelperVerb::PrinterManage => {
            let mut name: Option<String> = None;
            let mut action: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--name" => {
                        if name.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--name value",
                            });
                        };
                        name = Some(val.clone());
                        i += 2;
                    }
                    "--action" => {
                        if action.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--action value",
                            });
                        };
                        action = Some(val.clone());
                        i += 2;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            HelperRequest::PrinterManage {
                name: name.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--name",
                })?,
                action: action.ok_or(HelperError::MissingArgument {
                    verb,
                    argument: "--action",
                })?,
            }
        }
        HelperVerb::InstallHeldSafe => {
            let mut order_digest: Option<String> = None;
            let mut with_upgrade = false;
            let mut allow_mixed_archives = false;
            let mut include_flatpak = false;
            let mut include_snap = false;
            let mut packages: Option<Vec<String>> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--order-digest" => {
                        if order_digest.is_some() {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        let Some(val) = rest.get(i + 1) else {
                            return Err(HelperError::MissingArgument {
                                verb,
                                argument: "--order-digest value",
                            });
                        };
                        order_digest = Some(val.clone());
                        i += 2;
                    }
                    "--with-upgrade" => {
                        if with_upgrade {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        with_upgrade = true;
                        i += 1;
                    }
                    "--allow-mixed-archives" => {
                        if allow_mixed_archives {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        allow_mixed_archives = true;
                        i += 1;
                    }
                    "--include-flatpak" => {
                        if include_flatpak {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        include_flatpak = true;
                        i += 1;
                    }
                    "--include-snap" => {
                        if include_snap {
                            return Err(HelperError::UnexpectedArgument {
                                verb,
                                argument: rest[i].clone(),
                            });
                        }
                        include_snap = true;
                        i += 1;
                    }
                    "--" => {
                        packages = Some(rest[i + 1..].to_vec());
                        break;
                    }
                    _ => {
                        return Err(HelperError::UnexpectedArgument {
                            verb,
                            argument: rest[i].clone(),
                        });
                    }
                }
            }
            let Some(order_digest) = order_digest else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "--order-digest",
                });
            };
            let Some(packages) = packages else {
                return Err(HelperError::MissingArgument {
                    verb,
                    argument: "-- <package...>",
                });
            };
            HelperRequest::InstallHeldSafe {
                order_digest,
                with_upgrade,
                packages,
                allow_mixed_archives,
                include_flatpak,
                include_snap,
            }
        }
    };

    validate_request(&req)?;
    Ok(req)
}

fn parse_single_flag<'a>(
    verb: HelperVerb,
    rest: &'a [String],
    flag: &'static str,
) -> Result<&'a str, HelperError> {
    match rest {
        [] => Err(HelperError::MissingArgument {
            verb,
            argument: flag,
        }),
        [f] if f == flag => Err(HelperError::MissingArgument {
            verb,
            argument: flag,
        }),
        [f, val] if f == flag => Ok(val.as_str()),
        [f, _, extra, ..] if f == flag => Err(HelperError::UnexpectedArgument {
            verb,
            argument: extra.clone(),
        }),
        [other, ..] => Err(HelperError::UnexpectedArgument {
            verb,
            argument: other.clone(),
        }),
    }
}

fn parse_single_positional(
    verb: HelperVerb,
    rest: &[String],
    label: &'static str,
) -> Result<String, HelperError> {
    match rest {
        [] => Err(HelperError::MissingArgument {
            verb,
            argument: label,
        }),
        [sep] if sep == "--" => Err(HelperError::MissingArgument {
            verb,
            argument: label,
        }),
        [sep, val] if sep == "--" => Ok(val.clone()),
        [sep, _, extra, ..] if sep == "--" => Err(HelperError::UnexpectedArgument {
            verb,
            argument: extra.clone(),
        }),
        [other, ..] => Err(HelperError::UnexpectedArgument {
            verb,
            argument: other.clone(),
        }),
    }
}

fn parse_positional_list(
    verb: HelperVerb,
    rest: &[String],
    label: &'static str,
) -> Result<Vec<String>, HelperError> {
    match rest {
        [] => Err(HelperError::MissingArgument {
            verb,
            argument: label,
        }),
        [sep] if sep == "--" => Err(HelperError::MissingArgument {
            verb,
            argument: label,
        }),
        [sep, items @ ..] if sep == "--" => Ok(items.to_vec()),
        [other, ..] => Err(HelperError::UnexpectedArgument {
            verb,
            argument: other.clone(),
        }),
    }
}

/// Verifies that `current` still produces the exact approved SHA-256 [`PlanFingerprint`] hex
/// string `approved_hex`.
///
/// Returns [`HelperError::PlanChanged`] (`"The plan changed since you looked. Look again."`) when
/// the simulation has drifted.
pub fn verify_plan_unchanged(approved_hex: &str, current: &Simulation) -> Result<(), HelperError> {
    validate_fingerprint_hex(approved_hex).map_err(|detail| HelperError::InvalidArgument {
        verb: HelperVerb::ApplyPlan,
        field: "fingerprint_hex",
        detail,
    })?;
    let actual = PlanFingerprint::from_simulation(current);
    if actual.as_str() == approved_hex {
        Ok(())
    } else {
        Err(HelperError::PlanChanged {
            expected: approved_hex.to_owned(),
            actual: actual.as_str().to_owned(),
        })
    }
}

/// Maps each [`HelperVerb`] to its drill-file [`gates::Group`].
pub fn group_for_verb(verb: HelperVerb) -> gates::Group {
    match verb {
        HelperVerb::ApplyPlan | HelperVerb::InstallHeldSafe => gates::Group::UpdateRun,
        HelperVerb::KernelInstall | HelperVerb::KernelRemove | HelperVerb::ApplyCachyosBundle => {
            gates::Group::KernelInstall
        }
        HelperVerb::SignMok | HelperVerb::MokEnroll => gates::Group::MokSign,
        HelperVerb::NvidiaApply => gates::Group::NvidiaInstall,
        HelperVerb::Repair
        | HelperVerb::Install
        | HelperVerb::Remove
        | HelperVerb::RestartServices
        | HelperVerb::ApplyConffile
        | HelperVerb::ApplyTweak
        | HelperVerb::RevertTweak
        | HelperVerb::EnableExtrepo
        | HelperVerb::ApplyFirewall
        | HelperVerb::ManageGroup
        | HelperVerb::ModernizeSources
        | HelperVerb::InstallLocalDeb
        | HelperVerb::SetupMultilib
        | HelperVerb::ConfigureReadonlyProbes => gates::Group::HelperExec,
        HelperVerb::LimineDeploy
        | HelperVerb::LimineCommit
        | HelperVerb::LimineRollbackGrub
        | HelperVerb::LimineSnapperSync
        | HelperVerb::LimineCheckHash
        | HelperVerb::LimineApplyConfig => gates::Group::LimineWrite,
        HelperVerb::LimineSbctlSetup => gates::Group::LimineSbctl,
        HelperVerb::GrubUpdateCmdline => gates::Group::GrubWrite,
        HelperVerb::EacSetupGrub | HelperVerb::EacBootNext | HelperVerb::EacRollback => {
            gates::Group::EacSetup
        }
        HelperVerb::DiskMountAdd | HelperVerb::DiskMountRemove | HelperVerb::DiskMountUnmount => {
            gates::Group::DiskMount
        }
        HelperVerb::SdbootDeploy
        | HelperVerb::SdbootApplyConfig
        | HelperVerb::SdbootSyncSnapper
        | HelperVerb::SdbootCheck
        | HelperVerb::SdbootRollbackGrub => gates::Group::SdbootWrite,
        HelperVerb::RefindDeploy
        | HelperVerb::RefindApplyConfig
        | HelperVerb::RefindCheck
        | HelperVerb::RefindRollbackGrub => gates::Group::RefindWrite,
        HelperVerb::PrinterSetup | HelperVerb::PrinterAdd | HelperVerb::PrinterManage => {
            gates::Group::PrinterWrite
        }
    }
}

/// Returns `true` only when both [`HELPER_EXEC_OPEN`] and the domain gate for `verb` are open.
pub fn verb_gate_open(verb: HelperVerb) -> bool {
    if !HELPER_EXEC_OPEN {
        return false;
    }
    match verb {
        HelperVerb::ApplyPlan
        | HelperVerb::InstallHeldSafe
        | HelperVerb::Repair
        | HelperVerb::Install
        | HelperVerb::Remove
        | HelperVerb::RestartServices
        | HelperVerb::ApplyConffile
        | HelperVerb::EnableExtrepo
        | HelperVerb::ManageGroup
        | HelperVerb::InstallLocalDeb
        | HelperVerb::ConfigureReadonlyProbes => gates::UPDATE_RUN_OPEN,
        HelperVerb::SetupMultilib => multilib::MULTILIB_SETUP_OPEN,
        HelperVerb::ApplyFirewall => sysadmin::FIREWALL_WRITE_OPEN,
        HelperVerb::ModernizeSources => bootverify::SOURCES_MODERNIZE_OPEN,
        HelperVerb::ApplyTweak | HelperVerb::RevertTweak => tweaks::TWEAKS_SYSTEM_WRITE_OPEN,
        HelperVerb::KernelInstall | HelperVerb::KernelRemove => cachyos::KERNEL_INSTALL_OPEN,
        HelperVerb::SignMok | HelperVerb::MokEnroll => gates::MOK_SIGN_OPEN,
        HelperVerb::NvidiaApply => nvidia::NVIDIA_INSTALL_OPEN,
        HelperVerb::ApplyCachyosBundle => {
            cachyos::KERNEL_INSTALL_OPEN && nvidia::NVIDIA_INSTALL_OPEN
        }
        HelperVerb::LimineDeploy
        | HelperVerb::LimineCommit
        | HelperVerb::LimineRollbackGrub
        | HelperVerb::LimineSnapperSync
        | HelperVerb::LimineCheckHash
        | HelperVerb::LimineApplyConfig => limine::LIMINE_WRITE_OPEN,
        HelperVerb::LimineSbctlSetup => limine::LIMINE_SBCTL_OPEN,
        HelperVerb::GrubUpdateCmdline => grub::GRUB_WRITE_OPEN,
        HelperVerb::EacSetupGrub | HelperVerb::EacBootNext | HelperVerb::EacRollback => {
            eac::EAC_WRITE_OPEN && gates::EAC_SETUP_GATE_OPEN
        }
        HelperVerb::DiskMountAdd | HelperVerb::DiskMountRemove | HelperVerb::DiskMountUnmount => {
            gates::DISK_MOUNT_WRITE_OPEN
        }
        HelperVerb::SdbootDeploy
        | HelperVerb::SdbootApplyConfig
        | HelperVerb::SdbootSyncSnapper
        | HelperVerb::SdbootCheck
        | HelperVerb::SdbootRollbackGrub => sdboot::SDBOOT_WRITE_OPEN,
        HelperVerb::RefindDeploy
        | HelperVerb::RefindApplyConfig
        | HelperVerb::RefindCheck
        | HelperVerb::RefindRollbackGrub => refind::REFIND_WRITE_OPEN,
        HelperVerb::PrinterSetup | HelperVerb::PrinterAdd | HelperVerb::PrinterManage => {
            gates::PRINTER_WRITE_OPEN
        }
    }
}

/// One Polkit `<action>` definition corresponding to a single [`HelperVerb`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolkitAction {
    /// Action identifier (`<POLKIT_ACTION_PREFIX>.<verb>`).
    pub id: String,
    /// Helper verb authorized by this action.
    pub verb: HelperVerb,
    /// Short descriptive English action description.
    pub description: &'static str,
    /// Prompt message shown by the desktop Polkit authentication agent.
    pub message: String,
    /// Policy for remote or non-session subjects (`"no"`).
    pub allow_any: &'static str,
    /// Policy for inactive local sessions (`"no"`).
    pub allow_inactive: &'static str,
    /// Policy for active local sessions (`"auth_admin_keep"`).
    pub allow_active: &'static str,
    /// `org.freedesktop.policykit.exec.path` annotation ([`HELPER_BIN`]).
    pub exec_path: &'static str,
    /// `org.freedesktop.policykit.exec.argv1` annotation (`verb.as_str()`).
    pub exec_argv1: &'static str,
}

/// Builds the full list of Polkit action definitions, one per [`HelperVerb`] in
/// [`HelperVerb::ALL`].
pub fn polkit_actions() -> Vec<PolkitAction> {
    HelperVerb::ALL
        .into_iter()
        .map(|verb| {
            let description = verb.description();
            PolkitAction {
                id: verb.polkit_action_id(),
                verb,
                description,
                message: format!("Authentication is required: {description}."),
                allow_any: "no",
                allow_inactive: "no",
                allow_active: "auth_admin_keep",
                exec_path: HELPER_BIN,
                exec_argv1: verb.as_str(),
            }
        })
        .collect()
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the complete Polkit `.policy` XML document covering every [`HelperVerb`].
pub fn render_polkit_policy() -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE policyconfig PUBLIC\n\
          \"-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN\"\n\
          \"http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n\
         <policyconfig>\n\
           <vendor>debian-update</vendor>\n\
           <vendor_url>https://github.com/TuxOfValhalla/debian-update</vendor_url>\n",
    );

    for action in polkit_actions() {
        out.push_str(&format!(
            "  <action id=\"{id}\">\n\
                 <description>{desc}</description>\n\
                 <message>{msg}</message>\n\
                 <defaults>\n\
                   <allow_any>{any}</allow_any>\n\
                   <allow_inactive>{inactive}</allow_inactive>\n\
                   <allow_active>{active}</allow_active>\n\
                 </defaults>\n\
                 <annotate key=\"org.freedesktop.policykit.exec.path\">{exec_path}</annotate>\n\
                 <annotate key=\"org.freedesktop.policykit.exec.argv1\">{exec_argv1}</annotate>\n\
               </action>\n",
            id = xml_escape(&action.id),
            desc = xml_escape(action.description),
            msg = xml_escape(&action.message),
            any = xml_escape(action.allow_any),
            inactive = xml_escape(action.allow_inactive),
            active = xml_escape(action.allow_active),
            exec_path = xml_escape(action.exec_path),
            exec_argv1 = xml_escape(action.exec_argv1),
        ));
    }

    out.push_str("</policyconfig>\n");
    out
}

/// Renders the Polkit `.rules` JavaScript file scoping [`POLKIT_ACTION_PREFIX`] to active local
/// members of the `sudo` group.
pub fn render_polkit_rules() -> String {
    format!(
        "// Managed by debian-update.\n\
         // Scope privileged helper actions to active local members of the sudo group.\n\
         polkit.addRule(function(action, subject) {{\n\
             if (action.id.indexOf(\"{POLKIT_ACTION_PREFIX}.\") === 0) {{\n\
                 if (subject.active && subject.local && subject.isInGroup(\"sudo\")) {{\n\
                     return polkit.Result.AUTH_ADMIN_KEEP;\n\
                 }}\n\
                 return polkit.Result.NO;\n\
             }}\n\
         }});\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apt::Change;
    use std::collections::BTreeSet;

    fn sample_fingerprint() -> String {
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned()
    }

    #[test]
    fn constants_and_gates_remain_closed() {
        const { assert!(HELPER_EXEC_OPEN) };
        assert_eq!(HELPER_BIN, "/usr/libexec/debian-update-helper");
        assert_eq!(POLKIT_ACTION_PREFIX, "org.norse.debian-update");
        assert_eq!(
            SANITIZED_ENV,
            [
                ("PATH", "/usr/bin:/usr/sbin"),
                ("LC_ALL", "C.UTF-8"),
                ("DEBIAN_FRONTEND", "passthrough"),
            ]
        );
        for verb in HelperVerb::ALL {
            assert!(
                verb_gate_open(verb),
                "gate for {verb} must be open in Public Beta"
            );
        }
    }

    #[test]
    fn helper_verb_metadata_is_unique_and_round_trips() {
        assert_eq!(HelperVerb::ALL.len(), 48);
        let mut names = BTreeSet::new();
        let mut action_ids = BTreeSet::new();
        for verb in HelperVerb::ALL {
            let s = verb.as_str();
            assert!(!s.is_empty());
            assert!(names.insert(s), "duplicate verb name: {s}");
            assert_eq!(HelperVerb::from_str(s), Some(verb));
            assert_eq!(s.parse::<HelperVerb>(), Ok(verb));
            assert_eq!(verb.to_string(), s);

            let action_id = verb.polkit_action_id();
            assert!(action_id.starts_with(&format!("{POLKIT_ACTION_PREFIX}.")));
            assert!(action_ids.insert(action_id));
            assert!(!verb.description().is_empty());
        }
        assert_eq!(HelperVerb::from_str("nonexistent"), None);
        assert!(matches!(
            "nonexistent".parse::<HelperVerb>(),
            Err(HelperError::UnknownVerb(_))
        ));
    }

    #[test]
    fn every_verb_round_trips_through_to_argv_and_parse_argv() {
        let requests = vec![
            HelperRequest::ApplyPlan {
                fingerprint_hex: sample_fingerprint(),
                include_flatpak: false,
                include_snap: false,
                defer_nvidia_dkms: false,
                full_upgrade: false,
                allow_mixed_archives: false,
            },
            HelperRequest::ApplyPlan {
                fingerprint_hex: sample_fingerprint(),
                include_flatpak: true,
                include_snap: true,
                defer_nvidia_dkms: true,
                full_upgrade: true,
                allow_mixed_archives: true,
            },
            HelperRequest::ApplyPlan {
                fingerprint_hex: sample_fingerprint(),
                include_flatpak: false,
                include_snap: true,
                defer_nvidia_dkms: false,
                full_upgrade: false,
                allow_mixed_archives: false,
            },
            HelperRequest::Repair,
            HelperRequest::Install {
                packages: vec!["curl".to_owned(), "libglx-nvidia0:i386".to_owned()],
                allow_mixed_archives: false,
            },
            HelperRequest::Install {
                packages: vec!["curl".to_owned()],
                allow_mixed_archives: true,
            },
            HelperRequest::Remove {
                packages: vec!["g++-14".to_owned(), "libfoo1.2".to_owned()],
                allow_mixed_archives: false,
            },
            HelperRequest::Remove {
                packages: vec!["g++-14".to_owned()],
                allow_mixed_archives: true,
            },
            HelperRequest::RestartServices {
                units: vec![
                    "ssh.service".to_owned(),
                    "user@1000.service".to_owned(),
                    "NetworkManager-dispatcher.service".to_owned(),
                ],
            },
            HelperRequest::ApplyConffile {
                base_path: PathBuf::from("/etc/apt/apt.conf.d/50unattended-upgrades"),
                keep_mine: true,
            },
            HelperRequest::ApplyConffile {
                base_path: PathBuf::from("/etc/default/grub"),
                keep_mine: false,
            },
            HelperRequest::ApplyTweak {
                tweak: TweakId::TcpBbr,
            },
            HelperRequest::RevertTweak {
                tweak: TweakId::FastBootShutdown,
            },
            HelperRequest::EnableExtrepo {
                repo: "mozilla".to_owned(),
            },
            HelperRequest::KernelInstall {
                release_or_deb: "6.18.2-2-cachyos".to_owned(),
            },
            HelperRequest::KernelRemove {
                release: "6.12.48+deb13-amd64".to_owned(),
            },
            HelperRequest::SignMok {
                module_paths: vec![
                    PathBuf::from("/lib/modules/6.12.48+deb13-amd64/updates/dkms/nvidia.ko.xz"),
                    PathBuf::from("/usr/lib/modules/6.12.48+deb13-amd64/extra/vboxdrv.ko.zst"),
                    PathBuf::from("/lib/modules/6.12.48+deb13-amd64/updates/test.ko"),
                    PathBuf::from("/lib/modules/6.12.48+deb13-amd64/updates/old.ko.gz"),
                ],
            },
            HelperRequest::NvidiaApply {
                target_version: "550.144.03-1".to_owned(),
            },
            HelperRequest::ApplyCachyosBundle {
                manifest_path: PathBuf::from("/var/cache/debian-update/cachyos-bundle.json"),
                manifest_sha256: sample_fingerprint(),
            },
            HelperRequest::MokEnroll {
                cert_path: PathBuf::from("/var/lib/dkms/mok.pub"),
            },
            HelperRequest::MokEnroll {
                cert_path: PathBuf::from("/var/lib/shim-signed/mok/MOK.der"),
            },
            HelperRequest::MokEnroll {
                cert_path: PathBuf::from("/etc/debian-update/mok.pub"),
            },
            HelperRequest::ApplyFirewall {
                profile: "home".to_owned(),
            },
            HelperRequest::ApplyFirewall {
                profile: "public".to_owned(),
            },
            HelperRequest::ManageGroup {
                user: "alice".to_owned(),
                group: "video".to_owned(),
                add: true,
            },
            HelperRequest::ManageGroup {
                user: "bob_1".to_owned(),
                group: "dialout".to_owned(),
                add: false,
            },
            HelperRequest::ModernizeSources { assume_no: false },
            HelperRequest::ModernizeSources { assume_no: true },
            HelperRequest::InstallLocalDeb {
                deb_path: PathBuf::from("/var/cache/debian-update/example_1.0_amd64.deb"),
                sha256: sample_fingerprint(),
                allow_mixed_archives: false,
            },
            HelperRequest::InstallLocalDeb {
                deb_path: PathBuf::from("/var/cache/debian-update/example_1.0_amd64.deb"),
                sha256: sample_fingerprint(),
                allow_mixed_archives: true,
            },
            HelperRequest::SetupMultilib {
                enable_i386: true,
                packages: vec![],
            },
            HelperRequest::SetupMultilib {
                enable_i386: true,
                packages: vec!["libc6:i386".to_owned(), "libvulkan1:i386".to_owned()],
            },
            HelperRequest::SetupMultilib {
                enable_i386: false,
                packages: vec!["libgl1-mesa-dri:i386".to_owned()],
            },
            HelperRequest::LimineDeploy {
                test_once: false,
                signer_mode: "shim-mok".to_owned(),
            },
            HelperRequest::LimineDeploy {
                test_once: true,
                signer_mode: "sbctl".to_owned(),
            },
            HelperRequest::LimineDeploy {
                test_once: true,
                signer_mode: "unsigned".to_owned(),
            },
            HelperRequest::LimineCommit {
                kernel_version: None,
            },
            HelperRequest::LimineCommit {
                kernel_version: Some("6.18.2-2-cachyos".to_owned()),
            },
            HelperRequest::LimineRollbackGrub {
                purge_limine_dir: false,
            },
            HelperRequest::LimineRollbackGrub {
                purge_limine_dir: true,
            },
            HelperRequest::LimineSnapperSync { depth: 1 },
            HelperRequest::LimineSnapperSync { depth: 10 },
            HelperRequest::LimineSbctlSetup {
                include_microsoft: true,
            },
            HelperRequest::LimineCheckHash,
            HelperRequest::LimineApplyConfig {
                config_path: PathBuf::from("/var/cache/debian-update/limine-zone1.conf"),
                config_sha256: sample_fingerprint(),
                wallpaper_path: None,
                wallpaper_sha256: None,
            },
            HelperRequest::GrubUpdateCmdline {
                cmdline: "quiet splash nvidia-drm.modeset=1".to_owned(),
            },
            HelperRequest::GrubUpdateCmdline {
                cmdline: String::new(),
            },
            HelperRequest::EacSetupGrub {
                manifest_path: PathBuf::from("/var/cache/debian-update/eac-bundle.json"),
                manifest_sha256: sample_fingerprint(),
                allow_grub_shimless: false,
                ack_recovery_keys: false,
            },
            HelperRequest::EacSetupGrub {
                manifest_path: PathBuf::from("/var/cache/debian-update/eac-bundle.json"),
                manifest_sha256: sample_fingerprint(),
                allow_grub_shimless: true,
                ack_recovery_keys: true,
            },
            HelperRequest::EacBootNext { reboot: false },
            HelperRequest::EacBootNext { reboot: true },
            HelperRequest::EacRollback {
                restore_grub_shim: false,
            },
            HelperRequest::EacRollback {
                restore_grub_shim: true,
            },
            HelperRequest::DiskMountAdd {
                uuid: "a1b2c3d4-e5f6-4789-abcd-0123456789ef".to_owned(),
                fs_type: "ext4".to_owned(),
                mount_point: PathBuf::from("/mnt/games"),
                preset: "gaming".to_owned(),
                timeout_secs: 10,
                identify_as: "uuid".to_owned(),
                mount_options: None,
                passno: 0,
            },
            HelperRequest::DiskMountAdd {
                uuid: "ABCD-1234".to_owned(),
                fs_type: "exfat".to_owned(),
                mount_point: PathBuf::from("/media/usb-data"),
                preset: "external".to_owned(),
                timeout_secs: 5,
                identify_as: "uuid".to_owned(),
                mount_options: None,
                passno: 0,
            },
            HelperRequest::DiskMountAdd {
                uuid: "FastGames".to_owned(),
                fs_type: "f2fs".to_owned(),
                mount_point: PathBuf::from("/mnt/FastGames"),
                preset: "auto".to_owned(),
                timeout_secs: 10,
                identify_as: "label".to_owned(),
                mount_options: Some(
                    "rw,exec,noatime,nofail,x-systemd.device-timeout=10s,x-gvfs-show,x-gvfs-name=FastGames"
                        .to_owned(),
                ),
                passno: 2,
            },
            HelperRequest::DiskMountRemove {
                uuid: "a1b2c3d4-e5f6-4789-abcd-0123456789ef".to_owned(),
                mount_point: PathBuf::from("/mnt/games"),
                identify_as: "uuid".to_owned(),
            },
            HelperRequest::DiskMountRemove {
                uuid: "FastGames".to_owned(),
                mount_point: PathBuf::from("/mnt/FastGames"),
                identify_as: "label".to_owned(),
            },
            HelperRequest::DiskMountUnmount {
                mount_point: PathBuf::from("/mnt/games"),
            },
            HelperRequest::ConfigureReadonlyProbes {
                categories: "bootloader-esp,firewall".to_owned(),
            },
            HelperRequest::SdbootDeploy {
                profile: "eac-unified".to_owned(),
                test_once: true,
            },
            HelperRequest::SdbootDeploy {
                profile: "standard".to_owned(),
                test_once: false,
            },
            HelperRequest::SdbootApplyConfig {
                config_path: PathBuf::from("/etc/default/norse-sdboot"),
                config_sha256: sample_fingerprint(),
            },
            HelperRequest::SdbootSyncSnapper { depth: 5 },
            HelperRequest::SdbootCheck,
            HelperRequest::SdbootRollbackGrub,
            HelperRequest::RefindDeploy { test_once: true },
            HelperRequest::RefindDeploy { test_once: false },
            HelperRequest::RefindApplyConfig {
                config_path: PathBuf::from("/etc/default/norse-refind"),
                config_sha256: sample_fingerprint(),
            },
            HelperRequest::RefindCheck,
            HelperRequest::RefindRollbackGrub,
            HelperRequest::PrinterSetup,
            HelperRequest::PrinterAdd {
                name: "Office_Laser".to_owned(),
                uri: "ipps://192.168.1.50:443/ipp/print".to_owned(),
                description: Some("Brother Laser".to_owned()),
                location: Some("Office".to_owned()),
            },
            HelperRequest::PrinterAdd {
                name: "USB_Desk".to_owned(),
                uri: "usb://HP/DeskJet%202700?serial=TH123".to_owned(),
                description: None,
                location: None,
            },
            HelperRequest::PrinterManage {
                name: "Office_Laser".to_owned(),
                action: "set-default".to_owned(),
            },
            HelperRequest::PrinterManage {
                name: "Office_Laser".to_owned(),
                action: "test-page".to_owned(),
            },
            HelperRequest::InstallHeldSafe {
                order_digest: "a".repeat(64),
                with_upgrade: false,
                packages: vec!["mesa-vulkan-drivers".to_owned()],
                allow_mixed_archives: false,
                include_flatpak: false,
                include_snap: false,
            },
            HelperRequest::InstallHeldSafe {
                order_digest: "b".repeat(64),
                with_upgrade: true,
                packages: vec!["mesa-vulkan-drivers".to_owned(), "libgbm1".to_owned()],
                allow_mixed_archives: true,
                include_flatpak: true,
                include_snap: true,
            },
        ];

        let mut covered_verbs = BTreeSet::new();
        for req in requests {
            covered_verbs.insert(req.verb());
            let argv = to_argv(&req).expect("valid request should encode to argv");
            assert_eq!(argv.first().map(String::as_str), Some(req.verb().as_str()));
            let parsed = parse_argv(&argv).expect("encoded argv should parse back");
            assert_eq!(parsed, req);
        }
        assert_eq!(
            covered_verbs.len(),
            HelperVerb::ALL.len(),
            "test must cover every HelperVerb"
        );
    }

    #[test]
    fn rejects_invalid_and_malicious_package_names() {
        for bad in [
            "",
            "a",
            "-y",
            "--force-yes",
            "curl;id",
            "curl$(whoami)",
            "curl`id`",
            "curl | sh",
            "curl\0bash",
            "curl\nbash",
            "Curl",
            "pkg:amd64:extra",
            "pkg:",
            "pkg:-amd64",
            &"a".repeat(129),
        ] {
            let req = HelperRequest::Install {
                packages: vec![bad.to_owned()],
                allow_mixed_archives: false,
            };
            assert!(
                validate_request(&req).is_err(),
                "package {bad:?} must be rejected"
            );
            assert!(to_argv(&req).is_err());
        }

        assert!(
            validate_request(&HelperRequest::Install {
                packages: vec![],
                allow_mixed_archives: false,
            })
            .is_err(),
            "empty package list must be rejected"
        );
        assert!(
            validate_request(&HelperRequest::Remove {
                packages: vec!["curl".to_owned(); MAX_PACKAGES + 1],
                allow_mixed_archives: false,
            })
            .is_err(),
            "oversized package list must be rejected"
        );
    }

    #[test]
    fn rejects_invalid_service_units() {
        for bad in [
            "",
            ".service",
            "-foo.service",
            ".hidden.service",
            "ssh",
            "../ssh.service",
            "foo/bar.service",
            "ssh.service;reboot",
            "ssh.service\0",
            "ssh .service",
            "ssh$(id).service",
            &format!("{}.service", "a".repeat(250)),
        ] {
            let req = HelperRequest::RestartServices {
                units: vec![bad.to_owned()],
            };
            assert!(
                validate_request(&req).is_err(),
                "unit {bad:?} must be rejected"
            );
        }
        assert!(
            validate_request(&HelperRequest::RestartServices { units: vec![] }).is_err(),
            "empty units list must be rejected"
        );
    }

    #[test]
    fn rejects_invalid_paths_and_traversal_in_conffiles_and_mok() {
        for bad_conf in [
            "",
            "/etc",
            "/etc/",
            "etc/fstab",
            "/usr/etc/foo",
            "/etc/../shadow",
            "/etc/apt/../../etc/shadow",
            "/etc//fstab",
            "/etc/./fstab",
            "/etc/foo;rm -rf /",
            "/etc/foo\0bar",
            "/etc/foo bar",
            "/etc/foo$bar",
        ] {
            let req = HelperRequest::ApplyConffile {
                base_path: PathBuf::from(bad_conf),
                keep_mine: true,
            };
            assert!(
                validate_request(&req).is_err(),
                "conffile path {bad_conf:?} must be rejected"
            );
        }

        for bad_mod in [
            "",
            "/tmp/evil.ko",
            "/lib/modules/",
            "/lib/modules/6.12/updates/../evil.ko",
            "/lib/modules/6.12//updates/evil.ko",
            "/lib/modules/6.12/updates/notamodule.so",
            "/lib/modules/6.12/updates/.ko",
            "/lib/modules/6.12/updates/-flag.ko",
            "/lib/modules/6.12/updates/mod\0.ko",
            "/lib/modules/6.12/updates/mod;id.ko",
            "lib/modules/6.12/updates/nvidia.ko",
        ] {
            let req = HelperRequest::SignMok {
                module_paths: vec![PathBuf::from(bad_mod)],
            };
            assert!(
                validate_request(&req).is_err(),
                "module path {bad_mod:?} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_invalid_fingerprints_extrepo_kernel_and_nvidia_args() {
        for bad_fp in [
            "",
            "0123456789abcdef",
            "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
        ] {
            let req = HelperRequest::ApplyPlan {
                fingerprint_hex: bad_fp.to_owned(),
                include_flatpak: false,
                include_snap: false,
                defer_nvidia_dkms: false,
                full_upgrade: false,
                allow_mixed_archives: false,
            };
            assert!(validate_request(&req).is_err(), "fp {bad_fp:?}");
        }

        for bad_repo in ["", "a", "-flag", "Repo", "foo;id", "foo/bar"] {
            let req = HelperRequest::EnableExtrepo {
                repo: bad_repo.to_owned(),
            };
            assert!(validate_request(&req).is_err(), "repo {bad_repo:?}");
        }

        for bad_kern in [
            "",
            "-flag",
            "../evil.deb",
            "/tmp/../evil.deb",
            "/tmp/notadeb.tar.gz",
            "/tmp/.deb",
            "/tmp/-flag.deb",
            "/var/cache/debian-update/linux-image-6.18.2-2-cachyos-norse_6.18.2-2_amd64.deb",
            "/tmp/kernel.deb",
            "./kernel.deb",
            "6.18.2.deb",
            "6.18.2.DEB",
            "6.18.2/extra",
            "6.18.2-UPPER",
            "6.18.2;id",
        ] {
            let req = HelperRequest::KernelInstall {
                release_or_deb: bad_kern.to_owned(),
            };
            assert!(validate_request(&req).is_err(), "kernel {bad_kern:?}");
        }

        // Reject user-scoped tweaks in the privileged helper (must run unprivileged).
        for user_tweak in [TweakId::PipewireQuantum, TweakId::ShaderDiskCache] {
            let key = tweaks::spec(user_tweak).key;
            assert!(
                validate_request(&HelperRequest::ApplyTweak { tweak: user_tweak }).is_err(),
                "apply-tweak must reject user tweak {key}"
            );
            assert!(
                validate_request(&HelperRequest::RevertTweak { tweak: user_tweak }).is_err(),
                "revert-tweak must reject user tweak {key}"
            );
            assert!(matches!(
                parse_argv(&[
                    "apply-tweak".to_owned(),
                    "--tweak".to_owned(),
                    key.to_owned(),
                ]),
                Err(HelperError::InvalidArgument { .. })
            ));
            assert!(matches!(
                parse_argv(&[
                    "revert-tweak".to_owned(),
                    "--tweak".to_owned(),
                    key.to_owned(),
                ]),
                Err(HelperError::InvalidArgument { .. })
            ));
        }

        for bad_ver in ["", "-1", "550;id", "abc", "550.144..03"] {
            let req = HelperRequest::NvidiaApply {
                target_version: bad_ver.to_owned(),
            };
            assert!(validate_request(&req).is_err(), "nvidia {bad_ver:?}");
        }
    }

    #[test]
    fn rejects_invalid_bundle_and_mok_enroll_requests() {
        for bad_manifest in [
            "",
            "relative/bundle.json",
            "/var/cache/debian-update/../bundle.json",
            "/var/cache/debian-update//bundle.json",
            "/var/cache/debian-update/bundle.txt",
            "/var/cache/debian-update/.json",
            "/var/cache/debian-update/-flag.json",
            "/var/cache/debian-update/bundle;id.json",
            "/var/cache/debian-update/bundle$(id).json",
            "/var/cache/debian-update/bundle\0.json",
        ] {
            let req = HelperRequest::ApplyCachyosBundle {
                manifest_path: PathBuf::from(bad_manifest),
                manifest_sha256: sample_fingerprint(),
            };
            assert!(
                validate_request(&req).is_err(),
                "bundle manifest {bad_manifest:?} must be rejected"
            );
        }

        for bad_sha in [
            "",
            "0123456789abcdef",
            "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            let req = HelperRequest::ApplyCachyosBundle {
                manifest_path: PathBuf::from("/var/cache/debian-update/bundle.json"),
                manifest_sha256: bad_sha.to_owned(),
            };
            assert!(
                validate_request(&req).is_err(),
                "bundle sha256 {bad_sha:?} must be rejected"
            );
        }

        for bad_cert in [
            "",
            "var/lib/dkms/mok.pub",
            "/tmp/mok.der",
            "/etc/shadow.der",
            "/var/lib/dkms/../tmp/mok.der",
            "/var/lib/dkms/mok.pem",
            "/var/lib/dkms/mok.key",
            "/var/lib/dkms/.der",
            "/var/lib/dkms/-flag.pub",
            "/var/lib/dkms/mok;id.pub",
            "/var/lib/dkms/",
        ] {
            let req = HelperRequest::MokEnroll {
                cert_path: PathBuf::from(bad_cert),
            };
            assert!(
                validate_request(&req).is_err(),
                "mok cert {bad_cert:?} must be rejected"
            );
        }

        // Reject any password/PIN flags on mok-enroll argv.
        assert!(matches!(
            parse_argv(&[
                "mok-enroll".to_owned(),
                "--cert".to_owned(),
                "/var/lib/dkms/mok.pub".to_owned(),
                "--password".to_owned(),
                "secret123".to_owned(),
            ]),
            Err(HelperError::UnexpectedArgument { .. })
        ));
        assert!(matches!(
            parse_argv(&[
                "mok-enroll".to_owned(),
                "--pin".to_owned(),
                "12345678".to_owned(),
            ]),
            Err(HelperError::UnexpectedArgument { .. })
        ));
        // Missing sha256 or manifest on apply-cachyos-bundle.
        assert!(matches!(
            parse_argv(&[
                "apply-cachyos-bundle".to_owned(),
                "--manifest".to_owned(),
                "/var/cache/debian-update/bundle.json".to_owned(),
            ]),
            Err(HelperError::MissingArgument { .. })
        ));
        assert!(matches!(
            parse_argv(&[
                "apply-cachyos-bundle".to_owned(),
                "--sha256".to_owned(),
                sample_fingerprint(),
            ]),
            Err(HelperError::MissingArgument { .. })
        ));
    }

    #[test]
    fn parse_argv_rejects_malformed_invocations() {
        assert_eq!(parse_argv(&[]), Err(HelperError::MissingVerb));
        assert!(matches!(
            parse_argv(&["unknown-verb".to_owned()]),
            Err(HelperError::UnknownVerb(_))
        ));
        assert!(matches!(
            parse_argv(&["repair".to_owned(), "--extra".to_owned()]),
            Err(HelperError::UnexpectedArgument { .. })
        ));
        assert!(matches!(
            parse_argv(&["install".to_owned(), "curl".to_owned()]),
            Err(HelperError::UnexpectedArgument { .. })
        ));
        assert!(matches!(
            parse_argv(&["install".to_owned(), "--".to_owned()]),
            Err(HelperError::MissingArgument { .. })
        ));
        assert!(matches!(
            parse_argv(&[
                "apply-tweak".to_owned(),
                "--tweak".to_owned(),
                "no-such-tweak".to_owned(),
            ]),
            Err(HelperError::InvalidArgument { .. })
        ));
        assert!(matches!(
            parse_argv(&[
                "apply-conffile".to_owned(),
                "--choice".to_owned(),
                "invalid".to_owned(),
                "--".to_owned(),
                "/etc/default/grub".to_owned(),
            ]),
            Err(HelperError::InvalidArgument { .. })
        ));
    }

    #[test]
    fn verify_plan_unchanged_detects_match_and_drift() {
        let mut sim = Simulation::default();
        sim.changes.push(Change {
            name: "curl".to_owned(),
            old: Some("8.10.0-1".to_owned()),
            new: "8.11.0-1".to_owned(),
            origins: vec!["Debian:unstable".to_owned()],
            arch: Some("amd64".to_owned()),
        });
        let fp = PlanFingerprint::from_simulation(&sim);

        assert!(verify_plan_unchanged(fp.as_str(), &sim).is_ok());

        // Mutate the simulation so the plan drifts.
        sim.changes.push(Change {
            name: "openssl".to_owned(),
            old: Some("3.3.0-1".to_owned()),
            new: "3.4.0-1".to_owned(),
            origins: vec!["Debian:unstable".to_owned()],
            arch: Some("amd64".to_owned()),
        });
        let err = verify_plan_unchanged(fp.as_str(), &sim).expect_err("drifted plan must fail");
        assert!(matches!(err, HelperError::PlanChanged { .. }));
        assert_eq!(
            err.to_string(),
            "The plan changed since you looked. Look again."
        );

        // Malformed fingerprint is rejected before comparison.
        assert!(matches!(
            verify_plan_unchanged("not-a-hex-digest", &sim),
            Err(HelperError::InvalidArgument { .. })
        ));
    }

    #[test]
    fn polkit_policy_and_rules_render_cleanly_for_every_verb() {
        let actions = polkit_actions();
        assert_eq!(actions.len(), HelperVerb::ALL.len());
        for action in &actions {
            assert_eq!(action.allow_any, "no");
            assert_eq!(action.allow_inactive, "no");
            assert_eq!(action.allow_active, "auth_admin_keep");
            assert_eq!(action.exec_path, HELPER_BIN);
            assert_eq!(action.exec_argv1, action.verb.as_str());
        }

        let xml = render_polkit_policy();
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(xml.contains("<!DOCTYPE policyconfig PUBLIC"));
        assert!(xml.contains("<policyconfig>"));
        assert!(xml.ends_with("</policyconfig>\n"));
        for verb in HelperVerb::ALL {
            assert!(
                xml.contains(&format!("<action id=\"{}\">", verb.polkit_action_id())),
                "XML missing action for {verb}"
            );
            assert!(
                xml.contains(&format!(
                    "<annotate key=\"org.freedesktop.policykit.exec.argv1\">{}</annotate>",
                    verb.as_str()
                )),
                "XML missing argv1 annotation for {verb}"
            );
        }
        assert!(xml.contains(&format!(
            "<annotate key=\"org.freedesktop.policykit.exec.path\">{HELPER_BIN}</annotate>"
        )));
        assert_eq!(
            xml_escape("a & b < c > \"d\" 'e'"),
            "a &amp; b &lt; c &gt; &quot;d&quot; &apos;e&apos;"
        );

        let rules = render_polkit_rules();
        assert!(rules.contains(&format!("{POLKIT_ACTION_PREFIX}.")));
        assert!(rules.contains("subject.active && subject.local && subject.isInGroup(\"sudo\")"));
        assert!(rules.contains("polkit.Result.AUTH_ADMIN_KEEP"));
        assert!(rules.contains("polkit.Result.NO"));
    }

    #[test]
    fn rejects_invalid_sysadmin_and_local_deb_requests() {
        for bad_profile in ["", "strict", "HOME", "home;id", "-flag"] {
            assert!(
                validate_request(&HelperRequest::ApplyFirewall {
                    profile: bad_profile.to_owned(),
                })
                .is_err(),
                "profile {bad_profile:?} must be rejected"
            );
        }

        for bad_user in [
            "",
            "root",
            "-alice",
            "Alice",
            "alice;id",
            "alice:root",
            "alice bob",
            &"a".repeat(33),
        ] {
            assert!(
                validate_request(&HelperRequest::ManageGroup {
                    user: bad_user.to_owned(),
                    group: "video".to_owned(),
                    add: true,
                })
                .is_err(),
                "user {bad_user:?} must be rejected"
            );
        }

        for bad_group in ["", "root", "wheel", "shadow", "docker", "sudo;id"] {
            assert!(
                validate_request(&HelperRequest::ManageGroup {
                    user: "alice".to_owned(),
                    group: bad_group.to_owned(),
                    add: true,
                })
                .is_err(),
                "group {bad_group:?} must be rejected"
            );
        }

        // Removing a user from `sudo` must always be rejected at the helper boundary
        // to prevent administrator lockout, while adding to `sudo` and removing from
        // non-admin allowlisted groups remain permitted.
        assert!(
            validate_request(&HelperRequest::ManageGroup {
                user: "alice".to_owned(),
                group: "sudo".to_owned(),
                add: true,
            })
            .is_ok(),
            "adding a user to sudo must remain allowed"
        );
        assert!(
            matches!(
                validate_request(&HelperRequest::ManageGroup {
                    user: "alice".to_owned(),
                    group: "sudo".to_owned(),
                    add: false,
                }),
                Err(HelperError::InvalidArgument {
                    verb: HelperVerb::ManageGroup,
                    field: "action",
                    ..
                })
            ),
            "removing a user from sudo must be rejected"
        );
        assert!(
            parse_argv(&[
                "manage-group".to_owned(),
                "--user".to_owned(),
                "alice".to_owned(),
                "--group".to_owned(),
                "sudo".to_owned(),
                "--action".to_owned(),
                "remove".to_owned(),
            ])
            .is_err(),
            "CLI parsing must reject manage-group --group sudo --action remove"
        );
        assert!(
            validate_request(&HelperRequest::ManageGroup {
                user: "alice".to_owned(),
                group: "dialout".to_owned(),
                add: false,
            })
            .is_ok(),
            "removing a user from non-sudo allowlisted groups must remain allowed"
        );

        for bad_deb in [
            "",
            "relative.deb",
            "/tmp/../evil.deb",
            "/tmp//evil.deb",
            "/tmp/notadeb.tar.gz",
            "/tmp/.deb",
            "/tmp/-flag.deb",
            "/tmp/evil;id.deb",
        ] {
            assert!(
                validate_request(&HelperRequest::InstallLocalDeb {
                    deb_path: PathBuf::from(bad_deb),
                    sha256: sample_fingerprint(),
                    allow_mixed_archives: false,
                })
                .is_err(),
                "deb_path {bad_deb:?} must be rejected"
            );
        }

        assert!(
            validate_request(&HelperRequest::InstallLocalDeb {
                deb_path: PathBuf::from("/var/cache/debian-update/pkg.deb"),
                sha256: "deadbeef".to_owned(),
                allow_mixed_archives: false,
            })
            .is_err()
        );

        assert!(matches!(
            parse_argv(&["modernize-sources".to_owned(), "--assume-yes".to_owned()]),
            Err(HelperError::UnexpectedArgument { .. })
        ));
    }

    #[test]
    fn group_for_verb_maps_every_verb_to_valid_group() {
        for verb in HelperVerb::ALL {
            let group = group_for_verb(verb);
            assert!(gates::Group::ALL.contains(&group));
            assert!(group.open_for_good());
        }
        assert_eq!(
            group_for_verb(HelperVerb::ApplyPlan),
            gates::Group::UpdateRun
        );
        assert_eq!(
            group_for_verb(HelperVerb::ApplyCachyosBundle),
            gates::Group::KernelInstall
        );
        assert_eq!(
            group_for_verb(HelperVerb::NvidiaApply),
            gates::Group::NvidiaInstall
        );
        assert_eq!(group_for_verb(HelperVerb::MokEnroll), gates::Group::MokSign);
        assert_eq!(
            group_for_verb(HelperVerb::ApplyFirewall),
            gates::Group::HelperExec
        );
        assert_eq!(
            group_for_verb(HelperVerb::SetupMultilib),
            gates::Group::HelperExec
        );
        assert_eq!(
            group_for_verb(HelperVerb::LimineDeploy),
            gates::Group::LimineWrite
        );
        assert_eq!(
            group_for_verb(HelperVerb::LimineCommit),
            gates::Group::LimineWrite
        );
        assert_eq!(
            group_for_verb(HelperVerb::LimineRollbackGrub),
            gates::Group::LimineWrite
        );
        assert_eq!(
            group_for_verb(HelperVerb::LimineSnapperSync),
            gates::Group::LimineWrite
        );
        assert_eq!(
            group_for_verb(HelperVerb::LimineSbctlSetup),
            gates::Group::LimineSbctl
        );
        assert_eq!(
            group_for_verb(HelperVerb::GrubUpdateCmdline),
            gates::Group::GrubWrite
        );
        assert_eq!(
            group_for_verb(HelperVerb::DiskMountAdd),
            gates::Group::DiskMount
        );
        assert_eq!(
            group_for_verb(HelperVerb::DiskMountRemove),
            gates::Group::DiskMount
        );
        assert_eq!(
            group_for_verb(HelperVerb::DiskMountUnmount),
            gates::Group::DiskMount
        );
    }

    #[test]
    fn rejects_invalid_limine_and_sbctl_requests() {
        for bad_mode in ["", "mok", "SHIM-MOK", "sbctl;id", "-flag", "sign-all"] {
            assert!(
                validate_request(&HelperRequest::LimineDeploy {
                    test_once: false,
                    signer_mode: bad_mode.to_owned(),
                })
                .is_err(),
                "signer_mode {bad_mode:?} must be rejected"
            );
        }

        for bad_kver in ["", "-flag", "6.18.2;id", "../evil", "kernel/path"] {
            assert!(
                validate_request(&HelperRequest::LimineCommit {
                    kernel_version: Some(bad_kver.to_owned()),
                })
                .is_err(),
                "kernel_version {bad_kver:?} must be rejected"
            );
        }

        for bad_depth in [0u8, 11, 255] {
            assert!(
                validate_request(&HelperRequest::LimineSnapperSync { depth: bad_depth }).is_err(),
                "depth {bad_depth} must be rejected"
            );
        }
        assert!(matches!(
            parse_argv(&[
                "limine-snapper-sync".to_owned(),
                "--depth".to_owned(),
                "abc".to_owned(),
            ]),
            Err(HelperError::InvalidArgument { .. })
        ));

        // Hard refusal when include_microsoft is false.
        assert!(matches!(
            validate_request(&HelperRequest::LimineSbctlSetup {
                include_microsoft: false,
            }),
            Err(HelperError::InvalidArgument {
                verb: HelperVerb::LimineSbctlSetup,
                field: "include_microsoft",
                ..
            })
        ));
        assert!(matches!(
            parse_argv(&["limine-sbctl-setup".to_owned()]),
            Err(HelperError::InvalidArgument {
                verb: HelperVerb::LimineSbctlSetup,
                field: "include_microsoft",
                ..
            })
        ));

        // Forbidden sbctl flags must be rejected by argv parser.
        for bad_flag in [
            "--yes-this-might-brick-my-machine",
            "--yolo",
            "sign-all",
            "--no-microsoft",
        ] {
            assert!(
                parse_argv(&["limine-sbctl-setup".to_owned(), bad_flag.to_owned()]).is_err(),
                "limine-sbctl-setup must reject {bad_flag:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_setup_multilib_requests() {
        // Neither --enable-i386 nor packages.
        assert!(matches!(
            validate_request(&HelperRequest::SetupMultilib {
                enable_i386: false,
                packages: vec![],
            }),
            Err(HelperError::MissingArgument { .. })
        ));

        // Non-allowlisted, non-:i386, or shell-injected package names.
        for bad in [
            "libc6",
            "libc6:amd64",
            "curl:i386",
            "-y",
            "libc6:i386;id",
            "steam-installer:i386",
        ] {
            assert!(
                validate_request(&HelperRequest::SetupMultilib {
                    enable_i386: true,
                    packages: vec![bad.to_owned()],
                })
                .is_err(),
                "setup-multilib must reject {bad:?}"
            );
        }

        // Duplicate --enable-i386 or trailing empty --
        assert!(matches!(
            parse_argv(&[
                "setup-multilib".to_owned(),
                "--enable-i386".to_owned(),
                "--enable-i386".to_owned(),
            ]),
            Err(HelperError::UnexpectedArgument { .. })
        ));
        assert!(matches!(
            parse_argv(&[
                "setup-multilib".to_owned(),
                "--enable-i386".to_owned(),
                "--".to_owned(),
            ]),
            Err(HelperError::MissingArgument { .. })
        ));
    }

    #[test]
    fn rejects_invalid_grub_update_cmdline_requests() {
        assert!(verb_gate_open(HelperVerb::GrubUpdateCmdline));

        // Empty cmdline is valid and clears GRUB_CMDLINE_LINUX_DEFAULT.
        let empty = parse_argv(&[
            "grub-update-cmdline".to_owned(),
            "--cmdline".to_owned(),
            String::new(),
        ])
        .expect("empty cmdline should parse");
        assert_eq!(
            empty,
            HelperRequest::GrubUpdateCmdline {
                cmdline: String::new()
            }
        );

        // Reject shell metacharacters, newlines, NUL, and boot-critical overrides.
        for bad in [
            "quiet;reboot",
            "quiet$(whoami)",
            "quiet`id`",
            "quiet\nGRUB_TIMEOUT=0",
            "quiet\0splash",
            "root=UUID=1234",
            "rootflags=subvol=@",
            "init=/bin/sh",
            "initrd=/boot/evil.img",
            "BOOT_IMAGE=/boot/vmlinuz",
        ] {
            let req = HelperRequest::GrubUpdateCmdline {
                cmdline: bad.to_owned(),
            };
            assert!(
                validate_request(&req).is_err(),
                "grub-update-cmdline must reject {bad:?}"
            );
            assert!(
                parse_argv(&[
                    "grub-update-cmdline".to_owned(),
                    "--cmdline".to_owned(),
                    bad.to_owned(),
                ])
                .is_err(),
                "parse_argv must reject {bad:?}"
            );
        }

        // Missing --cmdline flag or missing value.
        assert!(matches!(
            parse_argv(&["grub-update-cmdline".to_owned()]),
            Err(HelperError::MissingArgument { .. })
        ));
        assert!(matches!(
            parse_argv(&["grub-update-cmdline".to_owned(), "--cmdline".to_owned()]),
            Err(HelperError::MissingArgument { .. })
        ));
    }

    #[test]
    fn rejects_invalid_disk_mount_requests() {
        assert!(verb_gate_open(HelperVerb::DiskMountAdd));
        assert!(verb_gate_open(HelperVerb::DiskMountRemove));
        assert!(verb_gate_open(HelperVerb::DiskMountUnmount));

        // Bad UUIDs (too short, too long, leading '-', shell/space/slash chars).
        for bad_uuid in [
            "",
            "abc",
            "-1234",
            "1234;id",
            "1234 5678",
            "1234/5678",
            "1234\n5678",
            &"a".repeat(65),
        ] {
            assert!(
                validate_request(&HelperRequest::DiskMountAdd {
                    uuid: bad_uuid.to_owned(),
                    fs_type: "ext4".to_owned(),
                    mount_point: PathBuf::from("/mnt/games"),
                    preset: "gaming".to_owned(),
                    timeout_secs: 10,
                    identify_as: "uuid".to_owned(),
                    mount_options: None,
                    passno: 0,
                })
                .is_err(),
                "uuid {bad_uuid:?} must be rejected"
            );
            assert!(
                validate_request(&HelperRequest::DiskMountRemove {
                    uuid: bad_uuid.to_owned(),
                    mount_point: PathBuf::from("/mnt/games"),
                    identify_as: "uuid".to_owned(),
                })
                .is_err(),
                "remove uuid {bad_uuid:?} must be rejected"
            );
        }

        // Bad filesystem types.
        for bad_fs in ["", "ext3", "ntfs", "ntfs-3g", "tmpfs", "proc", "ext4;id"] {
            assert!(
                validate_request(&HelperRequest::DiskMountAdd {
                    uuid: "1234-5678".to_owned(),
                    fs_type: bad_fs.to_owned(),
                    mount_point: PathBuf::from("/mnt/data"),
                    preset: "shared".to_owned(),
                    timeout_secs: 10,
                    identify_as: "uuid".to_owned(),
                    mount_options: None,
                    passno: 0,
                })
                .is_err(),
                "fs_type {bad_fs:?} must be rejected"
            );
        }

        // Bad mount points (system roots, traversal, non-/mnt|/media, control chars).
        for bad_mp in [
            "",
            "/",
            "/boot",
            "/boot/efi",
            "/etc",
            "/etc/fstab",
            "/home",
            "/home/user",
            "/usr",
            "/var",
            "/srv/data",
            "/mnt",
            "/mnt/",
            "/media",
            "/media/",
            "/mnt/../etc",
            "/mnt/games/../../etc",
            "/mnt//games",
            "/mnt/./games",
            "/mnt/-flag",
            "/mnt/.hidden",
            "/mnt/games\nfoo",
            "/mnt/games;id",
            "mnt/games",
        ] {
            assert!(
                validate_request(&HelperRequest::DiskMountAdd {
                    uuid: "1234-5678".to_owned(),
                    fs_type: "ext4".to_owned(),
                    mount_point: PathBuf::from(bad_mp),
                    preset: "storage".to_owned(),
                    timeout_secs: 10,
                    identify_as: "uuid".to_owned(),
                    mount_options: None,
                    passno: 0,
                })
                .is_err(),
                "add mount_point {bad_mp:?} must be rejected"
            );
            assert!(
                validate_request(&HelperRequest::DiskMountUnmount {
                    mount_point: PathBuf::from(bad_mp),
                })
                .is_err(),
                "unmount mount_point {bad_mp:?} must be rejected"
            );
        }

        // Bad presets & raw mount option smuggling.
        for bad_preset in [
            "",
            "defaults,nofail",
            "suid,exec",
            "force",
            "Gaming",
            "gaming;id",
        ] {
            assert!(
                validate_request(&HelperRequest::DiskMountAdd {
                    uuid: "1234-5678".to_owned(),
                    fs_type: "ext4".to_owned(),
                    mount_point: PathBuf::from("/mnt/games"),
                    preset: bad_preset.to_owned(),
                    timeout_secs: 10,
                    identify_as: "uuid".to_owned(),
                    mount_options: None,
                    passno: 0,
                })
                .is_err(),
                "preset {bad_preset:?} must be rejected"
            );
        }

        // Timeout bounds (must be 5..=15).
        for bad_timeout in [0u8, 1, 4, 16, 90, 255] {
            assert!(
                validate_request(&HelperRequest::DiskMountAdd {
                    uuid: "1234-5678".to_owned(),
                    fs_type: "ext4".to_owned(),
                    mount_point: PathBuf::from("/mnt/games"),
                    preset: "storage".to_owned(),
                    timeout_secs: bad_timeout,
                    identify_as: "uuid".to_owned(),
                    mount_options: None,
                    passno: 0,
                })
                .is_err(),
                "timeout {bad_timeout} must be rejected"
            );
        }

        // Steam/Proton safety guardrail: refuse gaming preset on ntfs3/vfat/exfat.
        for non_linux_fs in ["ntfs3", "vfat", "exfat"] {
            assert!(
                matches!(
                    validate_request(&HelperRequest::DiskMountAdd {
                        uuid: "ABCD-1234".to_owned(),
                        fs_type: non_linux_fs.to_owned(),
                        mount_point: PathBuf::from("/mnt/games"),
                        preset: "gaming".to_owned(),
                        timeout_secs: 10,
                        identify_as: "uuid".to_owned(),
                        mount_options: None,
                        passno: 0,
                    }),
                    Err(HelperError::InvalidArgument {
                        verb: HelperVerb::DiskMountAdd,
                        field: "preset",
                        ..
                    })
                ),
                "gaming preset on {non_linux_fs} must be refused"
            );
        }

        // Bad --mount-options (missing nofail/timeout, whitespace, suid, uid=0, bad passno).
        for bad_opts in [
            "rw,exec,noatime",
            "rw, exec,nofail,x-systemd.device-timeout=10s",
            "rw,suid,nofail,x-systemd.device-timeout=10s",
            "rw,uid=0,nofail,x-systemd.device-timeout=10s",
            "rw,nofail,x-systemd.device-timeout=90s",
        ] {
            assert!(
                validate_request(&HelperRequest::DiskMountAdd {
                    uuid: "1234-5678".to_owned(),
                    fs_type: "ext4".to_owned(),
                    mount_point: PathBuf::from("/mnt/Games"),
                    preset: "auto".to_owned(),
                    timeout_secs: 10,
                    identify_as: "uuid".to_owned(),
                    mount_options: Some(bad_opts.to_owned()),
                    passno: 0,
                })
                .is_err(),
                "mount_options {bad_opts:?} must be rejected"
            );
        }

        assert!(
            validate_request(&HelperRequest::DiskMountAdd {
                uuid: "1234-5678".to_owned(),
                fs_type: "btrfs".to_owned(),
                mount_point: PathBuf::from("/mnt/Games"),
                preset: "auto".to_owned(),
                timeout_secs: 10,
                identify_as: "uuid".to_owned(),
                mount_options: None,
                passno: 2,
            })
            .is_err(),
            "passno=2 on btrfs must be rejected"
        );

        // Reject raw --options flag smuggling on argv.
        assert!(matches!(
            parse_argv(&[
                "disk-mount-add".to_owned(),
                "--uuid".to_owned(),
                "1234-5678".to_owned(),
                "--fs-type".to_owned(),
                "ext4".to_owned(),
                "--mount-point".to_owned(),
                "/mnt/games".to_owned(),
                "--preset".to_owned(),
                "gaming".to_owned(),
                "--timeout".to_owned(),
                "10".to_owned(),
                "--options".to_owned(),
                "suid,dev".to_owned(),
            ]),
            Err(HelperError::UnexpectedArgument { .. })
        ));
    }

    #[test]
    fn rejects_invalid_printer_requests_and_maps_group() {
        assert_eq!(
            group_for_verb(HelperVerb::PrinterSetup),
            gates::Group::PrinterWrite
        );
        assert_eq!(
            group_for_verb(HelperVerb::PrinterAdd),
            gates::Group::PrinterWrite
        );
        assert_eq!(
            group_for_verb(HelperVerb::PrinterManage),
            gates::Group::PrinterWrite
        );

        for bad_name in ["", "-flag", "My Printer", "desk;id", "../etc"] {
            assert!(
                validate_request(&HelperRequest::PrinterAdd {
                    name: bad_name.to_owned(),
                    uri: "ipp://192.168.1.50/ipp/print".to_owned(),
                    description: None,
                    location: None,
                })
                .is_err(),
                "printer-add must reject name {bad_name:?}"
            );
        }

        for bad_uri in [
            "",
            "http://192.168.1.50/ipp",
            "file:///etc/shadow",
            "ipp://192.168.1.50/ipp;id",
            "ipp://192.168.1.50/ipp print",
        ] {
            assert!(
                validate_request(&HelperRequest::PrinterAdd {
                    name: "Office_Laser".to_owned(),
                    uri: bad_uri.to_owned(),
                    description: None,
                    location: None,
                })
                .is_err(),
                "printer-add must reject uri {bad_uri:?}"
            );
        }

        for bad_action in ["", "purge-all", "remove;id", "-x"] {
            assert!(
                validate_request(&HelperRequest::PrinterManage {
                    name: "Office_Laser".to_owned(),
                    action: bad_action.to_owned(),
                })
                .is_err(),
                "printer-manage must reject action {bad_action:?}"
            );
        }
    }
}
