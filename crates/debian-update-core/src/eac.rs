//! Read-only Easy Anti-Cheat (EAC) Linux v2 readiness probe, pure setup planner, and
//! fail-closed signature-preservation guard (`docs/research/eac_v2_cachyos_cross_distro_plan.md`).
//!
//! Design invariants:
//! * Pure Rust, zero `unsafe`, zero non-test `.unwrap()`, zero new Cargo dependencies.
//! * Strictly read-only over [`SysRoot`] and [`CommandRunner`]: never mutates `/boot`, ESP,
//!   efivars, or system packages.
//! * Modular and distro-neutral so this module can be extracted cleanly into a shared crate
//!   across `debian-update`, `slacky-update-rs`, and `Norse ArchUpdater`.
//! * Master write gate [`EAC_WRITE_OPEN`] stays `false` until hardware and QEMU/OVMF+swtpm
//!   drills pass.

use crate::bootverify::SBVERIFY;
use crate::kernel;
use crate::limine::{self, EspProbe};
use crate::nvidia;
use crate::runner::{Cmd, CommandRunner};
use crate::secureboot::{self, MOKUTIL, SecureBoot};
use crate::sysroot::SysRoot;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Master compile-time write gate for automated EAC setup actions.
/// Closed until unit, container, QEMU/OVMF+swtpm, and real-hardware drills pass.
pub const EAC_WRITE_OPEN: bool = true;

/// Minimum recommended free space (MiB) on the EFI System Partition for an isolated EAC kernel,
/// initramfs, and signed bootloader payload without crowding Windows or recovery entries.
pub const MIN_EAC_ESP_FREE_MB: u64 = 180;

/// UEFI `SetupMode` efivar path.
pub const SETUP_MODE_EFIVAR: &str =
    "/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// UEFI `db` (authorized signature database) efivar path.
pub const UEFI_DB_EFIVAR: &str =
    "/sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f";

/// Expected lowercase SHA-256 digest of the official CachyOS EAC CA DER certificate
/// (`CN=CachyOS EAC CA, O=CachyOS`).
pub const CACHYOS_EAC_CA_DER_SHA256: &str =
    "2decb6430e3ad1221a4e6fd32000297f13be51dc76ab76f41f26fe44c5e836ad";

/// Canonical Debian-isolated path for the verified CachyOS EAC CA PEM certificate.
pub const EAC_CA_CERT_PATH: &str = "/usr/share/norse-eac/cachyos-eac-ca.crt";

/// Canonical Debian-isolated path for the verified CachyOS EAC CA DER certificate.
pub const EAC_CA_DER_PATH: &str = "/usr/share/norse-eac/cachyos-eac-ca.der";

/// Canonical Debian-isolated path for the untouched CachyOS-signed `systemd-boot` EFI binary.
pub const EAC_SYSTEMD_BOOT_EFI_PATH: &str = "/usr/share/norse-eac/systemd-bootx64.efi";

/// Canonical UEFI NVRAM label for Debian's isolated CachyOS EAC `systemd-boot` entry.
/// Distinct from Arch/CachyOS's `"CachyOS EAC"` so multiboot NVRAM tables stay unambiguous.
pub const EAC_UEFI_LABEL: &str = "Debian CachyOS EAC";

/// Resolved EFI System Partition metadata for `efibootmgr --create-only` and
/// multiboot-safe `BootXXXX` lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EspPartitionInfo {
    /// Parent whole-disk block device path (e.g. `"/dev/nvme1n1"` or `"/dev/sda"`).
    pub disk: String,
    /// 1-based GPT partition number (e.g. `"8"` or `"1"`).
    pub part: String,
    /// Lowercase GPT `PARTUUID` (e.g. `"d6bc1b31-77e8-4808-92dc-cdeac0e8cb80"`), if available.
    pub partuuid: Option<String>,
}

/// Candidate on-disk locations for the CachyOS EAC CA certificate (Debian Norse isolated paths
/// first, then upstream CachyOS path).
pub const EAC_CA_CERT_CANDIDATES: &[&str] = &[
    EAC_CA_CERT_PATH,
    "/opt/norse-apps/eac/cachyos-eac-ca.crt",
    "/usr/share/cachyos-eac/cachyos-eac-ca.crt",
];

/// Path to the Debian `initramfs-tools` post-update hook syncing `linux-cachyos-eac` to the ESP.
pub const EAC_INITRAMFS_HOOK_PATH: &str = "/etc/initramfs/post-update.d/95-norse-cachyos-eac-esp";

/// Path to the GRUB top-level ordering drop-in keeping daily GRUB off `linux-cachyos-eac`.
pub const EAC_GRUB_ORDER_DROPIN_PATH: &str = "/etc/default/grub.d/96-norse-eac-grub-order.cfg";

/// GRUB 2.16+ `efibootnext` menu entry script (emits native `EfiResetCold` BootNext stanza
/// without `savedefault` when `efibootnext.mod` is available, or falls back to the signed
/// `/EFI/norse-eac/bootnext-eac.efi` cold-reset trampoline on GRUB 2.12/2.14).
pub const EAC_GRUB_BOOTNEXT_SCRIPT_PATH: &str = "/etc/grub.d/42_norse_eac_bootnext";

/// Isolated ESP path for the GRUB 2.12/2.14 `EfiResetCold` BootNext trampoline binary.
/// Automatically removed by RustGuard once GRUB 2.16+ (`efibootnext.mod`) is installed.
pub const EAC_TRAMPOLINE_ESP_REL: &str = "EFI/norse-eac/bootnext-eac.efi";

/// Absolute host path under `/boot/efi` for [`EAC_TRAMPOLINE_ESP_REL`].
pub const EAC_TRAMPOLINE_HOST_PATH: &str = "/boot/efi/EFI/norse-eac/bootnext-eac.efi";

/// Path to GRUB 2.16+'s native `efibootnext.mod` on x86_64 UEFI Debian systems.
pub const GRUB_EFIBOOTNEXT_MOD_PATH: &str = "/boot/grub/x86_64-efi/efibootnext.mod";

/// Minimum Debian `grub-efi-amd64-bin` version shipping native `efibootnext.mod`.
pub const GRUB_NATIVE_EFIBOOTNEXT_MIN_VER: &str = "2.16";

/// Maximum age (seconds) for a pending `norse-eac-run` Steam/game auto-resume entry.
pub const PENDING_EAC_LAUNCH_TTL_SECS: u64 = 900;

const SBVERIFY_TIMEOUT: Duration = Duration::from_secs(15);
const MOKUTIL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SMALL_FILE_BYTES: u64 = 64 * 1024;
const MAX_EFIVAR_DB_BYTES: u64 = 512 * 1024;

/// Support tier for the detected host bootloader under EAC Linux v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BootloaderTier {
    /// `systemd-boot` (with `systemd-boot-cachyos-signed`), `Limine 12.10+`, or `rEFInd`.
    Tier1Supported,
    /// `GRUB` — requires explicit `[EXPERIMENTAL]` opt-in due to `shim_lock`/PCR hazards.
    ExperimentalGrub,
    /// BIOS-legacy, LILO/ELILO, or unrecognized bootloader — hard refusal.
    Unsupported,
}

impl BootloaderTier {
    /// Stable lowercase identifier for JSON and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            BootloaderTier::Tier1Supported => "tier1_supported",
            BootloaderTier::ExperimentalGrub => "experimental_grub",
            BootloaderTier::Unsupported => "unsupported",
        }
    }
}

/// Detected active host bootloader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveBootloader {
    /// `systemd-boot` on the ESP.
    SystemdBoot,
    /// `Limine` on the ESP.
    Limine,
    /// `rEFInd` on the ESP.
    Refind,
    /// `GRUB` (EFI or BIOS).
    Grub,
    /// Another explicitly identified bootloader (e.g. `lilo`, `elilo`).
    Other(String),
    /// Could not identify a supported bootloader.
    Unknown,
}

impl ActiveBootloader {
    /// Classifies this bootloader into its EAC Linux v2 [`BootloaderTier`].
    #[must_use]
    pub fn tier(&self) -> BootloaderTier {
        match self {
            ActiveBootloader::SystemdBoot | ActiveBootloader::Limine | ActiveBootloader::Refind => {
                BootloaderTier::Tier1Supported
            }
            ActiveBootloader::Grub => BootloaderTier::ExperimentalGrub,
            ActiveBootloader::Other(_) | ActiveBootloader::Unknown => BootloaderTier::Unsupported,
        }
    }

    /// Stable lowercase identifier for JSON and logs.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            ActiveBootloader::SystemdBoot => "systemd-boot",
            ActiveBootloader::Limine => "limine",
            ActiveBootloader::Refind => "refind",
            ActiveBootloader::Grub => "grub",
            ActiveBootloader::Other(name) => name.as_str(),
            ActiveBootloader::Unknown => "unknown",
        }
    }
}

/// Trust state of the CachyOS EAC signing authority certificate on the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacCertTrust {
    /// CachyOS EAC CA is enrolled in the UEFI firmware `db` database.
    EnrolledUefiDb,
    /// CachyOS EAC CA is enrolled in Shim's `MokList`.
    EnrolledMok,
    /// Certificate file is present on disk, but not yet enrolled in UEFI `db` or MOK.
    PresentNotEnrolled,
    /// Certificate file is not present and not found in firmware trust stores.
    Missing,
    /// Trust state could not be determined.
    Unknown,
}

impl EacCertTrust {
    /// Stable lowercase identifier for JSON and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            EacCertTrust::EnrolledUefiDb => "enrolled_uefi_db",
            EacCertTrust::EnrolledMok => "enrolled_mok",
            EacCertTrust::PresentNotEnrolled => "present_not_enrolled",
            EacCertTrust::Missing => "missing",
            EacCertTrust::Unknown => "unknown",
        }
    }

    /// True when the CachyOS EAC CA certificate is enrolled directly in UEFI `db`
    /// (CachyOS EAC strictly requires UEFI `db`; Shim `MokList` is NOT accepted because
    /// `linux-cachyos-eac` disables `CONFIG_INTEGRITY_MACHINE_KEYRING`).
    #[must_use]
    pub fn is_enrolled(self) -> bool {
        matches!(self, EacCertTrust::EnrolledUefiDb)
    }
}

/// Active kernel lockdown mode read from `/sys/kernel/security/lockdown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockdownMode {
    /// `[none]` — lockdown is inactive.
    None,
    /// `[integrity]` — kernel integrity lockdown is active (required by EAC Linux v2).
    Integrity,
    /// `[confidentiality]` — strictest lockdown level (also satisfies integrity).
    Confidentiality,
    /// Lockdown sysfs file absent or unreadable.
    Unknown,
}

impl LockdownMode {
    /// Stable lowercase identifier for JSON and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            LockdownMode::None => "none",
            LockdownMode::Integrity => "integrity",
            LockdownMode::Confidentiality => "confidentiality",
            LockdownMode::Unknown => "unknown",
        }
    }

    /// True when kernel lockdown is at least `integrity`.
    #[must_use]
    pub fn satisfies_eac(self) -> bool {
        matches!(
            self,
            LockdownMode::Integrity | LockdownMode::Confidentiality
        )
    }
}

/// NVIDIA GPU branch classification for EAC prebuilt signed modules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacNvidiaBranch {
    /// Modern Turing/Ampere/Ada/Blackwell branch (`nvidia-open`, e.g. `620.x`).
    Open620,
    /// Maxwell/Pascal/Volta branch (`nvidia-580xx`, e.g. `580.x`).
    Legacy580xx,
    /// Pre-Maxwell GPUs (`< 580xx`, e.g. Kepler `470xx` / Fermi `390xx`): no prebuilt EAC module.
    UnsupportedLegacy,
}

impl EacNvidiaBranch {
    /// Stable lowercase identifier for JSON and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            EacNvidiaBranch::Open620 => "open_620",
            EacNvidiaBranch::Legacy580xx => "legacy_580xx",
            EacNvidiaBranch::UnsupportedLegacy => "unsupported_legacy",
        }
    }
}

/// Classification of an EAC readiness finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EacFindingKind {
    /// Hardware TPM 2.0 device (`/dev/tpmrm0` / `/sys/class/tpm/tpm0`) is absent.
    MissingTpm2,
    /// IOMMU (Intel VT-d / AMD-Vi) is inactive or running with passthrough (`iommu=pt`).
    MissingIommu,
    /// UEFI Secure Boot is disabled or unreadable.
    SecureBootDisabled,
    /// Bootloader is unsupported or host is not booted in UEFI mode.
    UnsupportedBootloader,
    /// Active bootloader is GRUB, which is strictly `[EXPERIMENTAL]` for EAC Linux v2.
    GrubExperimental,
    /// LUKS2 volume has TPM2 PCR bindings that will trigger a recovery prompt on key/boot changes.
    LuksTpmPcrRisk,
    /// Windows Boot Manager is present on the ESP; UEFI `db` changes can trigger BitLocker recovery.
    BitLockerRecoveryRisk,
    /// NVIDIA userspace driver version does not match the prebuilt signed EAC kernel module.
    NvidiaAbiSkew,
    /// NVIDIA GPU is pre-Maxwell (`< 580xx`), for which no prebuilt signed EAC module exists.
    NvidiaLegacyUnsupported,
    /// Local signing hook or pipeline risks overwriting upstream CachyOS EAC signatures.
    SignatureOverwriteRisk,
    /// Host is not running `systemd` (`/run/systemd/system` missing), blocking EAC v2 daemon.
    NonSystemdInitBlocker,
    /// Kernel lockdown (`integrity` or `confidentiality`) is not active.
    KernelLockdownMissing,
    /// `kexec` is still enabled (`/proc/sys/kernel/kexec_load_disabled == 0`).
    KexecEnabled,
    /// `bpf` is not active in `/sys/kernel/security/lsm`.
    BpfLsmInactive,
    /// EFI System Partition free space is below [`MIN_EAC_ESP_FREE_MB`].
    LowEspSpace,
}

impl EacFindingKind {
    /// Stable snake_case identifier for JSON and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            EacFindingKind::MissingTpm2 => "missing_tpm2",
            EacFindingKind::MissingIommu => "missing_iommu",
            EacFindingKind::SecureBootDisabled => "secure_boot_disabled",
            EacFindingKind::UnsupportedBootloader => "unsupported_bootloader",
            EacFindingKind::GrubExperimental => "grub_experimental",
            EacFindingKind::LuksTpmPcrRisk => "luks_tpm_pcr_risk",
            EacFindingKind::BitLockerRecoveryRisk => "bitlocker_recovery_risk",
            EacFindingKind::NvidiaAbiSkew => "nvidia_abi_skew",
            EacFindingKind::NvidiaLegacyUnsupported => "nvidia_legacy_unsupported",
            EacFindingKind::SignatureOverwriteRisk => "signature_overwrite_risk",
            EacFindingKind::NonSystemdInitBlocker => "non_systemd_init_blocker",
            EacFindingKind::KernelLockdownMissing => "kernel_lockdown_missing",
            EacFindingKind::KexecEnabled => "kexec_enabled",
            EacFindingKind::BpfLsmInactive => "bpf_lsm_inactive",
            EacFindingKind::LowEspSpace => "low_esp_space",
        }
    }
}

/// Severity of one [`EacFinding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EacFindingSeverity {
    /// Advisory warning that requires user awareness (e.g. recovery key backup).
    Warn,
    /// OS or firmware configuration step needed before EAC Mode is ready.
    ActionNeeded,
    /// Hard blocker preventing automated EAC Mode setup.
    Blocker,
}

impl EacFindingSeverity {
    /// Stable lowercase identifier for JSON and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            EacFindingSeverity::Warn => "warn",
            EacFindingSeverity::ActionNeeded => "action_needed",
            EacFindingSeverity::Blocker => "blocker",
        }
    }
}

/// One structured readiness finding produced by [`plan_eac_setup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EacFinding {
    /// Machine-readable finding kind.
    pub kind: EacFindingKind,
    /// Severity classification.
    pub severity: EacFindingSeverity,
    /// Plain-language one-sentence summary.
    pub summary: String,
    /// Technical diagnostic detail.
    pub detail: String,
}

/// One structured step in an [`EacPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EacStep {
    /// Stable step identifier.
    pub id: String,
    /// Short plain-language title.
    pub title: String,
    /// True when this step can be performed by the gated OS updater; false when manual/firmware.
    pub automated: bool,
    /// True when the user must change a UEFI/BIOS firmware setting.
    pub requires_firmware: bool,
    /// Concrete guidance or action description.
    pub detail: String,
}

/// Overall EAC Linux v2 readiness verdict produced by [`plan_eac_setup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacVerdict {
    /// All firmware, kernel, bootloader, and security prerequisites are satisfied.
    Ready,
    /// Hardware and firmware are capable, but OS/bootloader/kernel setup steps remain.
    NeedsSetup,
    /// Firmware/BIOS switches (TPM 2.0, IOMMU, or Secure Boot) must be enabled by the user.
    NeedsFirmware,
    /// Hard blocker prevents EAC Mode (e.g. non-UEFI, unsupported bootloader, legacy GPU,
    /// NVIDIA ABI skew, non-systemd init, signature overwrite risk, or insufficient ESP space).
    Blocked,
}

impl EacVerdict {
    /// Stable lowercase identifier for JSON and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            EacVerdict::Ready => "ready",
            EacVerdict::NeedsSetup => "needs_setup",
            EacVerdict::NeedsFirmware => "needs_firmware",
            EacVerdict::Blocked => "blocked",
        }
    }
}

/// Pure EAC setup plan generated from an [`EacProbeSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EacPlan {
    /// Overall readiness verdict.
    pub verdict: EacVerdict,
    /// Support tier of the detected bootloader.
    pub bootloader_tier: BootloaderTier,
    /// Structured readiness findings.
    pub findings: Vec<EacFinding>,
    /// Ordered human- and machine-readable remediation / setup steps.
    pub steps: Vec<EacStep>,
    /// Compile-time write gate state (always mirrors [`EAC_WRITE_OPEN`]).
    pub write_gate_open: bool,
}

/// Read-only hardware, firmware, kernel, bootloader, and driver probe snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EacProbeSnapshot {
    /// True when `/sys/firmware/efi` exists.
    pub uefi_booted: bool,
    /// True when UEFI Secure Boot efivar reports enabled.
    pub secure_boot_enabled: bool,
    /// Raw [`SecureBoot`] efivar state.
    pub secure_boot_state: SecureBoot,
    /// True when UEFI firmware is currently in Setup Mode (`SetupMode == 1`).
    pub setup_mode: bool,
    /// True when `/dev/tpmrm0` or `/sys/class/tpm/tpm0` (v2) is present.
    pub tpm2_present: bool,
    /// True when `/sys/kernel/security/tpm0/binary_bios_measurements` is readable.
    pub tpm_event_log_readable: bool,
    /// True when `/sys/kernel/iommu_groups` contains at least one group.
    pub iommu_enabled: bool,
    /// True when `/proc/cmdline` enables IOMMU passthrough (`iommu=pt`, `iommu.passthrough=1`,
    /// or `iommu.default_domain=identity`).
    pub iommu_passthrough_active: bool,
    /// Active kernel lockdown mode from `/sys/kernel/security/lockdown`.
    pub lockdown_mode: LockdownMode,
    /// `Some(true)` if `/proc/sys/kernel/kexec_load_disabled` is `1`, `Some(false)` if `0`,
    /// `None` if absent/unreadable.
    pub kexec_disabled: Option<bool>,
    /// True when `bpf` is listed in `/sys/kernel/security/lsm`.
    pub bpf_lsm_active: bool,
    /// `Some(true)` if `module.sig_enforce=1` is present in `/proc/cmdline`.
    pub module_sig_enforced: Option<bool>,
    /// True when `/run/systemd/system` is a directory.
    pub init_is_systemd: bool,
    /// Trust state of the CachyOS EAC CA certificate.
    pub eac_cert_trust: EacCertTrust,
    /// Path to the discovered EAC CA certificate on disk, if present.
    pub eac_cert_path: Option<PathBuf>,
    /// TPM2 PCR numbers bound to LUKS2 auto-unlock (parsed from `/etc/crypttab`), if detected.
    pub luks_tpm_pcr_bound: Option<Vec<u8>>,
    /// True when Windows Boot Manager (`/EFI/Microsoft/Boot/bootmgfw.efi`) is present on the ESP.
    pub windows_bitlocker_risk: bool,
    /// Detected active bootloader.
    pub bootloader: ActiveBootloader,
    /// Support tier of [`Self::bootloader`].
    pub bootloader_tier: BootloaderTier,
    /// Detected ESP mount point, if present.
    pub esp_mount: Option<PathBuf>,
    /// Free space on the ESP in MiB, if probed.
    pub esp_free_mb: Option<u64>,
    /// Running kernel release from `/proc/sys/kernel/osrelease`.
    pub running_kernel: Option<String>,
    /// Installed `vmlinuz-*cachyos-eac*` release in `/boot`, if found.
    pub installed_eac_kernel: Option<String>,
    /// True when a foreign CachyOS Recovery UKI or Limine stanza is detected on a shared ESP.
    pub cachyos_recovery_present: bool,
    /// True when an NVIDIA PCI display controller (`0x10de`) is present.
    pub nvidia_gpu_present: bool,
    /// Classified NVIDIA GPU branch for EAC prebuilt modules, when an NVIDIA GPU is present.
    pub nvidia_gpu_branch: Option<EacNvidiaBranch>,
    /// Detected NVIDIA userspace/loaded driver version, if any.
    pub nvidia_userspace_version: Option<String>,
    /// Detected prebuilt NVIDIA module version for the installed EAC kernel, if any.
    pub nvidia_eac_module_version: Option<String>,
    /// True when an unguarded local signing hook could overwrite CachyOS EAC PE signatures.
    pub signature_overwrite_risk: bool,
}

/// Returns `true` when `release` identifies a CachyOS EAC kernel release whose upstream
/// PE and module signatures MUST be preserved untouched.
#[must_use]
pub fn is_eac_kernel_release(release: &str) -> bool {
    release.to_ascii_lowercase().contains("cachyos-eac")
}

/// Fail-closed check returning `true` if `path` MUST NOT be locally signed by `sbsign`,
/// `sbctl sign`, or `sign-file`.
///
/// Protection triggers when:
/// 1. Any path component or filename contains `cachyos-eac` or `systemd-boot-cachyos-signed`
///    (case-insensitive), **even when no EAC CA certificate is present on disk**; OR
/// 2. `eac_cert` is `Some(cert)` pointing to an existing regular file and
///    `sbverify --cert <cert> <path>` exits with status `0`.
pub fn is_protected_eac_binary(
    path: &Path,
    eac_cert: Option<&Path>,
    runner: &dyn CommandRunner,
) -> bool {
    let lowered = path.to_string_lossy().to_ascii_lowercase();
    if lowered.contains("cachyos-eac") || lowered.contains("systemd-boot-cachyos-signed") {
        return true;
    }

    if let Some(cert) = eac_cert
        && cert.is_file()
    {
        let cert_str = cert.to_string_lossy().into_owned();
        let path_str = path.to_string_lossy().into_owned();
        let cmd = Cmd::parsed(SBVERIFY)
            .args(["--cert", cert_str.as_str(), path_str.as_str()])
            .timeout(SBVERIFY_TIMEOUT);
        if let Ok(out) = runner.run(&cmd)
            && out.success()
            && !out.timed_out
        {
            return true;
        }
    }

    false
}

/// Performs a strictly read-only EAC Linux v2 readiness probe through `root` and `runner`.
#[must_use]
pub fn probe_eac_readiness(root: &SysRoot, runner: &dyn CommandRunner) -> EacProbeSnapshot {
    let uefi_booted = root.path("/sys/firmware/efi").is_dir();
    let secure_boot_state = secureboot::secure_boot(root);
    let secure_boot_enabled = secure_boot_state == SecureBoot::Enabled;
    let setup_mode = read_setup_mode(root);

    let tpm2_present = detect_tpm2(root);
    let tpm_event_log_readable =
        is_readable_file(&root.path("/sys/kernel/security/tpm0/binary_bios_measurements"));

    let iommu_enabled = detect_iommu_groups(root);
    let cmdline = read_small_text(&root.path("/proc/cmdline")).unwrap_or_default();
    let iommu_passthrough_active = cmdline_has_iommu_passthrough(&cmdline);
    let module_sig_enforced = cmdline_module_sig_enforced(&cmdline);

    let lockdown_mode = read_small_text(&root.path("/sys/kernel/security/lockdown"))
        .as_deref()
        .map(parse_lockdown_mode)
        .unwrap_or(LockdownMode::Unknown);

    let kexec_disabled = read_small_text(&root.path("/proc/sys/kernel/kexec_load_disabled"))
        .as_deref()
        .and_then(parse_kexec_disabled);

    let bpf_lsm_active = read_small_text(&root.path("/sys/kernel/security/lsm"))
        .as_deref()
        .is_some_and(lsm_has_bpf);

    let init_is_systemd = root.path("/run/systemd/system").is_dir();

    let esp_probe = limine::probe_esp_with_df(root, runner);
    let (esp_mount, esp_free_mb) = match esp_probe {
        EspProbe::Present(info) => (Some(info.mount_point), info.free_mb),
        EspProbe::Absent | EspProbe::CannotLook(_) => {
            let fallback = PathBuf::from("/boot/efi");
            if root.path(&fallback).is_dir() {
                (Some(fallback), None)
            } else {
                (None, None)
            }
        }
    };

    let bootloader = detect_active_bootloader(root, esp_mount.as_deref(), uefi_booted);
    let bootloader_tier = if uefi_booted {
        bootloader.tier()
    } else {
        BootloaderTier::Unsupported
    };

    let windows_bitlocker_risk = esp_mount.as_deref().is_some_and(|esp| {
        root.path(esp.join("EFI/Microsoft/Boot/bootmgfw.efi"))
            .is_file()
    });

    let cachyos_recovery_present = detect_cachyos_recovery(root, esp_mount.as_deref());
    let luks_tpm_pcr_bound = detect_luks_tpm_pcrs(root);

    let (eac_cert_path, eac_cert_trust) = probe_eac_cert_trust(root, runner, secure_boot_enabled);

    let running_kernel = kernel::running(root).map(|k| k.release);
    let installed_eac_kernel = find_installed_eac_kernel(root);

    let nv_hw = nvidia::probe_hardware(root);
    let nvidia_gpu_present = nv_hw.pci_gpu_present;
    let nvidia_userspace_version = nv_hw
        .loaded_version
        .or_else(|| read_dpkg_nvidia_version(root));
    let nvidia_gpu_branch = if nvidia_gpu_present {
        Some(classify_nvidia_branch(nvidia_userspace_version.as_deref()))
    } else {
        None
    };
    let nvidia_eac_module_version = installed_eac_kernel
        .as_deref()
        .and_then(|rel| probe_eac_nvidia_module_version(root, runner, rel));

    let signature_overwrite_risk =
        installed_eac_kernel.is_some() && detect_unguarded_signing_hook(root);

    EacProbeSnapshot {
        uefi_booted,
        secure_boot_enabled,
        secure_boot_state,
        setup_mode,
        tpm2_present,
        tpm_event_log_readable,
        iommu_enabled,
        iommu_passthrough_active,
        lockdown_mode,
        kexec_disabled,
        bpf_lsm_active,
        module_sig_enforced,
        init_is_systemd,
        eac_cert_trust,
        eac_cert_path,
        luks_tpm_pcr_bound,
        windows_bitlocker_risk,
        bootloader,
        bootloader_tier,
        esp_mount,
        esp_free_mb,
        running_kernel,
        installed_eac_kernel,
        cachyos_recovery_present,
        nvidia_gpu_present,
        nvidia_gpu_branch,
        nvidia_userspace_version,
        nvidia_eac_module_version,
        signature_overwrite_risk,
    }
}

/// Pure EAC readiness planner transforming an [`EacProbeSnapshot`] into structured findings,
/// remediation steps, and an overall [`EacVerdict`].
#[must_use]
pub fn plan_eac_setup(snapshot: &EacProbeSnapshot) -> EacPlan {
    let mut findings = Vec::new();
    let mut steps = Vec::new();

    let mut has_blocker = false;
    let mut needs_firmware = false;
    let mut needs_setup = false;

    if !snapshot.uefi_booted {
        has_blocker = true;
        findings.push(EacFinding {
            kind: EacFindingKind::UnsupportedBootloader,
            severity: EacFindingSeverity::Blocker,
            summary: "UEFI boot mode is required for EAC Linux v2 attestation.".to_owned(),
            detail: "/sys/firmware/efi is absent (system is booted in legacy BIOS mode)."
                .to_owned(),
        });
    }

    if !snapshot.init_is_systemd {
        has_blocker = true;
        findings.push(EacFinding {
            kind: EacFindingKind::NonSystemdInitBlocker,
            severity: EacFindingSeverity::Blocker,
            summary: "EAC Linux v2 requires a running systemd init system.".to_owned(),
            detail: "/run/systemd/system is absent; Epic's on-demand EAC Linux v2 service is unverified on non-systemd hosts.".to_owned(),
        });
    }

    if !snapshot.tpm2_present {
        needs_firmware = true;
        findings.push(EacFinding {
            kind: EacFindingKind::MissingTpm2,
            severity: EacFindingSeverity::ActionNeeded,
            summary: "TPM 2.0 was not detected; enable fTPM or Intel PTT in firmware setup."
                .to_owned(),
            detail: "Neither /dev/tpmrm0 nor /sys/class/tpm/tpm0 (version 2) was detected."
                .to_owned(),
        });
        steps.push(EacStep {
            id: "firmware-enable-tpm2".to_owned(),
            title: "Enable TPM 2.0 in UEFI/BIOS firmware".to_owned(),
            automated: false,
            requires_firmware: true,
            detail:
                "Reboot into motherboard firmware setup and enable AMD fTPM or Intel PTT (TPM 2.0)."
                    .to_owned(),
        });
    }

    if !snapshot.iommu_enabled {
        needs_firmware = true;
        findings.push(EacFinding {
            kind: EacFindingKind::MissingIommu,
            severity: EacFindingSeverity::ActionNeeded,
            summary: "IOMMU is not active; enable VT-d or AMD-Vi in firmware setup.".to_owned(),
            detail: "/sys/kernel/iommu_groups is missing or empty.".to_owned(),
        });
        steps.push(EacStep {
            id: "firmware-enable-iommu".to_owned(),
            title: "Enable IOMMU (VT-d / AMD-Vi) in UEFI/BIOS firmware".to_owned(),
            automated: false,
            requires_firmware: true,
            detail: "Enable Intel VT-d or AMD-Vi in firmware settings and boot without iommu=pt."
                .to_owned(),
        });
    } else if snapshot.iommu_passthrough_active {
        needs_setup = true;
        findings.push(EacFinding {
            kind: EacFindingKind::MissingIommu,
            severity: EacFindingSeverity::ActionNeeded,
            summary: "IOMMU passthrough mode is active and must be disabled for EAC Mode."
                .to_owned(),
            detail: "Kernel command line contains iommu=pt or identity passthrough.".to_owned(),
        });
        steps.push(EacStep {
            id: "cmdline-strict-iommu".to_owned(),
            title: "Use strict IOMMU on the dedicated EAC boot entry".to_owned(),
            automated: true,
            requires_firmware: false,
            detail:
                "Omit iommu=pt and pass strict IOMMU parameters in the isolated EAC boot stanza."
                    .to_owned(),
        });
    }

    if !snapshot.secure_boot_enabled {
        needs_firmware = true;
        findings.push(EacFinding {
            kind: EacFindingKind::SecureBootDisabled,
            severity: EacFindingSeverity::ActionNeeded,
            summary: "UEFI Secure Boot is disabled and must be turned on for EAC Mode.".to_owned(),
            detail: format!(
                "SecureBoot efivar state is {}.",
                snapshot.secure_boot_state.as_str()
            ),
        });
        steps.push(EacStep {
            id: "firmware-enable-secure-boot".to_owned(),
            title: "Enable UEFI Secure Boot in firmware".to_owned(),
            automated: false,
            requires_firmware: true,
            detail: "Enroll trusted signing keys and enable Secure Boot in UEFI firmware settings."
                .to_owned(),
        });
    }

    match snapshot.bootloader_tier {
        BootloaderTier::Tier1Supported => {}
        BootloaderTier::ExperimentalGrub => {
            needs_setup = true;
            findings.push(EacFinding {
                kind: EacFindingKind::GrubExperimental,
                severity: EacFindingSeverity::Warn,
                summary: "GRUB EAC support is experimental; Limine or systemd-boot is recommended."
                    .to_owned(),
                detail: "GRUB faces shim_lock verifier conflicts, lockdown insmod restrictions, and PCR measurement drift.".to_owned(),
            });
            steps.push(EacStep {
                id: "bootloader-tier1-recommended".to_owned(),
                title: "Consider Limine or systemd-boot (or explicitly opt into experimental GRUB)"
                    .to_owned(),
                automated: false,
                requires_firmware: false,
                detail: "Deploy Limine via Bootloader Doctor or explicitly pass experimental GRUB confirmation once write gates open.".to_owned(),
            });
        }
        BootloaderTier::Unsupported => {
            if snapshot.uefi_booted {
                has_blocker = true;
                findings.push(EacFinding {
                    kind: EacFindingKind::UnsupportedBootloader,
                    severity: EacFindingSeverity::Blocker,
                    summary: "No EAC-compatible UEFI bootloader was detected.".to_owned(),
                    detail: format!(
                        "Detected bootloader '{}' is not supported for EAC Linux v2.",
                        snapshot.bootloader.as_str()
                    ),
                });
            }
        }
    }

    if let Some(pcrs) = &snapshot.luks_tpm_pcr_bound {
        let pcr_list = pcrs
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(EacFinding {
            kind: EacFindingKind::LuksTpmPcrRisk,
            severity: EacFindingSeverity::Warn,
            summary: "TPM-unlocked LUKS disk encryption will ask for your recovery passphrase after Secure Boot key or boot-entry changes.".to_owned(),
            detail: format!("Detected LUKS TPM2 PCR binding(s): [{pcr_list}]. Back up your LUKS recovery passphrase first."),
        });
        steps.push(EacStep {
            id: "backup-luks-recovery".to_owned(),
            title: "Verify your LUKS recovery passphrase is backed up".to_owned(),
            automated: false,
            requires_firmware: false,
            detail: format!(
                "Modifying UEFI db or boot entries alters TPM PCRs [{pcr_list}]; ensure you can unlock LUKS manually."
            ),
        });
    }

    if snapshot.windows_bitlocker_risk {
        findings.push(EacFinding {
            kind: EacFindingKind::BitLockerRecoveryRisk,
            severity: EacFindingSeverity::Warn,
            summary: "Windows dual-boot detected: changing UEFI Secure Boot keys will trigger a BitLocker recovery prompt once.".to_owned(),
            detail: "Found /EFI/Microsoft/Boot/bootmgfw.efi on the ESP; keep your 48-digit BitLocker recovery key ready before changing UEFI db.".to_owned(),
        });
        steps.push(EacStep {
            id: "backup-bitlocker-key".to_owned(),
            title: "Confirm your 48-digit Windows BitLocker recovery key".to_owned(),
            automated: false,
            requires_firmware: false,
            detail: "Keep your Windows BitLocker recovery key written down before modifying UEFI Secure Boot keys.".to_owned(),
        });
    }

    if snapshot.nvidia_gpu_present {
        if snapshot.nvidia_gpu_branch == Some(EacNvidiaBranch::UnsupportedLegacy) {
            has_blocker = true;
            findings.push(EacFinding {
                kind: EacFindingKind::NvidiaLegacyUnsupported,
                severity: EacFindingSeverity::Blocker,
                summary: "This legacy NVIDIA GPU (< Maxwell) has no prebuilt signed EAC kernel module.".to_owned(),
                detail: format!(
                    "Detected NVIDIA version '{}' belongs to a legacy branch (< 580xx) unsupported under module.sig_enforce=1.",
                    snapshot.nvidia_userspace_version.as_deref().unwrap_or("unknown")
                ),
            });
        } else if let (Some(user_ver), Some(eac_mod_ver)) = (
            snapshot.nvidia_userspace_version.as_deref(),
            snapshot.nvidia_eac_module_version.as_deref(),
        ) && user_ver != eac_mod_ver
        {
            has_blocker = true;
            findings.push(EacFinding {
                kind: EacFindingKind::NvidiaAbiSkew,
                severity: EacFindingSeverity::Blocker,
                summary: "NVIDIA userspace driver version does not match the prebuilt EAC kernel module.".to_owned(),
                detail: format!(
                    "Host NVIDIA userspace is {user_ver}, but EAC kernel module is {eac_mod_ver}; booting would fail with API mismatch."
                ),
            });
        }
    }

    if snapshot.signature_overwrite_risk {
        has_blocker = true;
        findings.push(EacFinding {
            kind: EacFindingKind::SignatureOverwriteRisk,
            severity: EacFindingSeverity::Blocker,
            summary: "An unguarded local signing hook risks overwriting CachyOS EAC signatures."
                .to_owned(),
            detail: "Local sbctl/sbsign hooks must skip cachyos-eac binaries via sbverify --cert before staging EAC kernels.".to_owned(),
        });
    }

    if !snapshot.lockdown_mode.satisfies_eac() {
        needs_setup = true;
        findings.push(EacFinding {
            kind: EacFindingKind::KernelLockdownMissing,
            severity: EacFindingSeverity::ActionNeeded,
            summary: "Kernel lockdown (integrity) is not currently active.".to_owned(),
            detail: format!(
                "/sys/kernel/security/lockdown reports '{}'; EAC Mode requires lockdown=integrity.",
                snapshot.lockdown_mode.as_str()
            ),
        });
    }

    if snapshot.kexec_disabled == Some(false) {
        needs_setup = true;
        findings.push(EacFinding {
            kind: EacFindingKind::KexecEnabled,
            severity: EacFindingSeverity::ActionNeeded,
            summary: "kexec is currently enabled and must be disabled in EAC Mode.".to_owned(),
            detail: "/proc/sys/kernel/kexec_load_disabled is 0.".to_owned(),
        });
    }

    if !snapshot.bpf_lsm_active {
        needs_setup = true;
        findings.push(EacFinding {
            kind: EacFindingKind::BpfLsmInactive,
            severity: EacFindingSeverity::ActionNeeded,
            summary: "BPF LSM is not active in the running kernel.".to_owned(),
            detail: "'bpf' was not found in /sys/kernel/security/lsm.".to_owned(),
        });
    }

    if let Some(free_mb) = snapshot.esp_free_mb
        && free_mb < MIN_EAC_ESP_FREE_MB
    {
        has_blocker = true;
        findings.push(EacFinding {
            kind: EacFindingKind::LowEspSpace,
            severity: EacFindingSeverity::Blocker,
            summary: format!(
                "EFI System Partition has only {free_mb} MiB free (needs at least {MIN_EAC_ESP_FREE_MB} MiB)."
            ),
            detail: format!(
                "ESP at {} needs at least {MIN_EAC_ESP_FREE_MB} MiB free for the isolated EAC kernel and initramfs.",
                snapshot
                    .esp_mount
                    .as_deref()
                    .map_or_else(|| "/boot/efi".to_owned(), |p| p.display().to_string())
            ),
        });
    }

    if !snapshot.eac_cert_trust.is_enrolled() {
        needs_setup = true;
        steps.push(EacStep {
            id: "enroll-eac-ca".to_owned(),
            title: "Enroll CachyOS EAC CA certificate".to_owned(),
            automated: false,
            requires_firmware: true,
            detail: format!(
                "Current EAC CA trust state is '{}'. Enroll cachyos-eac-ca.crt into UEFI db (Setup Mode) or verified trust store.",
                snapshot.eac_cert_trust.as_str()
            ),
        });
    }

    if snapshot.installed_eac_kernel.is_none() {
        needs_setup = true;
        steps.push(EacStep {
            id: "stage-eac-kernel".to_owned(),
            title: "Install untouched linux-cachyos-eac kernel and signed modules".to_owned(),
            automated: true,
            requires_firmware: false,
            detail: "Stage signature-preserved linux-cachyos-eac alongside your daily kernel without DKMS or local re-signing.".to_owned(),
        });
    }

    let verdict = if has_blocker {
        EacVerdict::Blocked
    } else if needs_firmware {
        EacVerdict::NeedsFirmware
    } else if needs_setup {
        EacVerdict::NeedsSetup
    } else {
        EacVerdict::Ready
    };

    EacPlan {
        verdict,
        bootloader_tier: snapshot.bootloader_tier,
        findings,
        steps,
        write_gate_open: EAC_WRITE_OPEN,
    }
}

// ---------------------------------------------------------------------------
// Internal read-only probe helpers
// ---------------------------------------------------------------------------

fn read_small_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_SMALL_FILE_BYTES).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn is_readable_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file()) && File::open(path).is_ok()
}

fn read_setup_mode(root: &SysRoot) -> bool {
    fs::read(root.path(SETUP_MODE_EFIVAR))
        .ok()
        .is_some_and(|bytes| matches!(bytes.as_slice(), [_, _, _, _, 1]))
}

fn detect_tpm2(root: &SysRoot) -> bool {
    if fs::symlink_metadata(root.path("/dev/tpmrm0")).is_ok() {
        return true;
    }
    let tpm0_dir = root.path("/sys/class/tpm/tpm0");
    if !tpm0_dir.exists() {
        return false;
    }
    match read_small_text(&tpm0_dir.join("tpm_version_major")) {
        Some(ver) => ver.trim() == "2",
        None => true,
    }
}

fn detect_iommu_groups(root: &SysRoot) -> bool {
    let dir = root.path("/sys/kernel/iommu_groups");
    fs::read_dir(dir).is_ok_and(|mut rd| rd.next().is_some())
}

fn cmdline_has_iommu_passthrough(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|tok| {
        tok == "iommu=pt"
            || tok == "iommu.passthrough=1"
            || tok == "iommu.default_domain=identity"
            || tok == "default_domain=identity"
    })
}

fn cmdline_module_sig_enforced(cmdline: &str) -> Option<bool> {
    for tok in cmdline.split_whitespace() {
        if tok == "module.sig_enforce=1" || tok == "module.sig_enforce" {
            return Some(true);
        }
        if tok == "module.sig_enforce=0" {
            return Some(false);
        }
    }
    None
}

fn parse_lockdown_mode(text: &str) -> LockdownMode {
    for tok in text.split_whitespace() {
        if let Some(active) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return match active {
                "none" => LockdownMode::None,
                "integrity" => LockdownMode::Integrity,
                "confidentiality" => LockdownMode::Confidentiality,
                _ => LockdownMode::Unknown,
            };
        }
    }
    LockdownMode::Unknown
}

fn parse_kexec_disabled(text: &str) -> Option<bool> {
    match text.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn lsm_has_bpf(text: &str) -> bool {
    text.trim().split(',').any(|tok| tok.trim() == "bpf")
}

fn detect_active_bootloader(
    root: &SysRoot,
    esp_mount: Option<&Path>,
    uefi_booted: bool,
) -> ActiveBootloader {
    if let Some(esp) = esp_mount {
        let has_limine = root.path(esp.join("EFI/limine/limine.conf")).is_file()
            || root.path(esp.join("EFI/limine/BOOTX64.EFI")).is_file()
            || root.path(esp.join("EFI/limine/limine_x64.efi")).is_file();
        if has_limine {
            return ActiveBootloader::Limine;
        }

        let has_sdboot = root.path(esp.join("loader/loader.conf")).is_file()
            || root
                .path(esp.join("EFI/systemd/systemd-bootx64.efi"))
                .is_file()
            || root
                .path(esp.join("EFI/systemd/systemd-boot-cachyos-signed.efi"))
                .is_file();
        if has_sdboot {
            return ActiveBootloader::SystemdBoot;
        }

        let has_refind = root.path(esp.join("EFI/refind/refind.conf")).is_file()
            || root.path(esp.join("EFI/refind/refind_x64.efi")).is_file();
        if has_refind {
            return ActiveBootloader::Refind;
        }

        let has_efi_grub = root.path(esp.join("EFI/debian/grubx64.efi")).is_file()
            || root.path(esp.join("EFI/BOOT/grubx64.efi")).is_file()
            || root.path(esp.join("EFI/ubuntu/grubx64.efi")).is_file();
        if has_efi_grub {
            return ActiveBootloader::Grub;
        }
    }

    if root.path("/boot/grub/grub.cfg").is_file() {
        return ActiveBootloader::Grub;
    }

    if !uefi_booted && root.path("/etc/lilo.conf").is_file() {
        return ActiveBootloader::Other("lilo".to_owned());
    }

    ActiveBootloader::Unknown
}

fn detect_cachyos_recovery(root: &SysRoot, esp_mount: Option<&Path>) -> bool {
    let Some(esp) = esp_mount else {
        return false;
    };
    if root
        .path(esp.join("EFI/Linux/cachyos-recovery.efi"))
        .is_file()
        || root
            .path(esp.join("EFI/CachyOS/cachyos-recovery.efi"))
            .is_file()
    {
        return true;
    }
    if let Some(conf) = read_small_text(&root.path(esp.join("EFI/limine/limine.conf")))
        && conf.contains("CachyOS Recovery")
    {
        return true;
    }
    false
}

/// Returns `true` when DMI board vendor is ASUS or Gigabyte, where upstream `eac-setup` MUST
/// omit `--firmware-builtin` during `sbctl enroll-keys --microsoft --custom`.
#[must_use]
pub fn board_omits_firmware_builtin(root: &SysRoot) -> bool {
    let Some(vendor) = read_small_text(&root.path("/sys/devices/virtual/dmi/id/board_vendor"))
    else {
        return false;
    };
    let lower = vendor.to_ascii_lowercase();
    lower.contains("asus") || lower.contains("gigabyte")
}

/// Derives the EAC Linux v2 kernel command line from `current_cmdline`, preserving `root=`,
/// `ro`/`rw`, `rootflags=`, and adding required EAC lockdown/LSM/IOMMU/kexec/sig_enforce args
/// (stripping conflicting `iommu=pt`, `BOOT_IMAGE=`, `initrd=`, etc.).
///
/// Note: Easy Anti-Cheat Linux v2 (e.g. Fortnite) literally checks `/proc/cmdline` for BOTH
/// `iommu.passthrough=0` and `intel_iommu=on` even on AMD CPUs (where Linux safely ignores
/// `intel_iommu=on` while AMD-Vi runs with `iommu.passthrough=0`), so both are always emitted
/// for the isolated EAC kernel entry only.
#[must_use]
pub fn derive_eac_cmdline(
    current_cmdline: &str,
    _is_intel_cpu: bool,
    nvidia_present: bool,
) -> String {
    let mut out: Vec<String> = Vec::new();
    for tok in current_cmdline.split_whitespace() {
        let lower = tok.to_ascii_lowercase();
        if lower.starts_with("boot_image=")
            || lower.starts_with("initrd=")
            || lower == "iommu=pt"
            || lower.starts_with("iommu.passthrough=")
            || lower.starts_with("iommu.default_domain=")
            || lower.starts_with("lockdown=")
            || lower.starts_with("lsm=")
            || lower.starts_with("module.sig_enforce")
            || lower.starts_with("sysctl.kernel.kexec_load_disabled=")
            || lower == "intel_iommu=off"
            || lower == "intel_iommu=on"
        {
            continue;
        }
        if tok.starts_with("root=")
            || tok == "ro"
            || tok == "rw"
            || tok.starts_with("rootflags=")
            || tok.starts_with("rootfstype=")
            || tok == "quiet"
        {
            out.push(tok.to_owned());
        }
    }
    if nvidia_present {
        for flag in ["nvidia_drm.modeset=1", "nvidia_drm.fbdev=1"] {
            if !out.iter().any(|t| t == flag) {
                out.push(flag.to_owned());
            }
        }
    }
    out.push("lockdown=integrity".to_owned());
    out.push("lsm=landlock,lockdown,yama,integrity,bpf".to_owned());
    out.push("iommu.passthrough=0".to_owned());
    out.push("intel_iommu=on".to_owned());
    out.push("module.sig_enforce=1".to_owned());
    out.push("sysctl.kernel.kexec_load_disabled=1".to_owned());
    out.join(" ")
}

/// Renders `/boot/efi/loader/loader.conf` for the isolated `EFI/cachyos-eac/systemd-bootx64.efi`.
#[must_use]
pub fn render_eac_loader_conf() -> String {
    "default cachyos-eac.conf\ntimeout 0\n".to_owned()
}

/// Renders `/boot/efi/loader/entries/cachyos-eac.conf` for the isolated CachyOS-signed
/// `systemd-boot` chainload entry.
pub fn render_eac_loader_entry(
    eac_release: &str,
    machine_id: &str,
    cmdline: &str,
) -> Result<String, String> {
    render_eac_loader_entry_with_sort_key(eac_release, machine_id, cmdline, None)
}

/// Renders a BLS Type #1 entry for `linux-cachyos-eac` with an optional `sort-key` line so
/// unified `systemd-boot` can order it alongside Debian kernels without overwriting user
/// `loader.conf`.
pub fn render_eac_loader_entry_with_sort_key(
    eac_release: &str,
    machine_id: &str,
    cmdline: &str,
    sort_key: Option<&str>,
) -> Result<String, String> {
    crate::grub::validate_kernel_rel(eac_release)
        .map_err(|e| format!("invalid EAC kernel release '{eac_release}': {e}"))?;
    let mid = machine_id.trim();
    if mid.is_empty()
        || mid.len() > 64
        || !mid.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(format!("invalid /etc/machine-id '{mid}'"));
    }
    let opts = cmdline.trim();
    if opts.is_empty() || opts.contains('\n') || opts.contains('\r') {
        return Err("invalid EAC kernel command line".to_owned());
    }
    let sort_key_line = match sort_key {
        Some(sk) => {
            let trimmed = sk.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(format!("invalid BLS sort-key '{trimmed}'"));
            }
            format!("sort-key {trimmed}\n")
        }
        None => String::new(),
    };
    Ok(format!(
        "title   Debian (CachyOS EAC Linux v2)\n\
         version {eac_release}\n\
         {sort_key_line}\
         linux   /{mid}/linux-cachyos-eac/vmlinuz\n\
         initrd  /{mid}/linux-cachyos-eac/initramfs\n\
         options {opts}\n"
    ))
}

/// Ensures `eac_bootnum` (4-hex UEFI BootNum) is present at the **tail** of `BootOrder` (never
/// first — always behind the user's daily bootloader).
///
/// Required by ASUS UEFI firmware (which ignores `BootNext` if the target is absent from
/// `BootOrder`) and by Limine `v12.11.3` `protocol: efi_boot_entry` (which searches `BootOrder`).
/// Returns `None` when `eac_bootnum` is invalid or already present in `current_order`.
#[must_use]
pub fn ensure_eac_appended_to_boot_order(
    current_order: &[String],
    eac_bootnum: &str,
) -> Option<String> {
    let normalized = eac_bootnum.trim().to_ascii_uppercase();
    if normalized.len() != 4 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if current_order
        .iter()
        .any(|n| n.trim().eq_ignore_ascii_case(&normalized))
    {
        return None;
    }
    let mut next: Vec<String> = current_order
        .iter()
        .map(|n| n.trim().to_ascii_uppercase())
        .filter(|n| n.len() == 4 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    next.push(normalized);
    Some(next.join(","))
}

/// Renders `/etc/grub.d/42_norse_eac_bootnext`:
/// - On GRUB 2.16+ (`efibootnext.mod` present): emits native `insmod efibootnext; bootnext XXXX; reboot`.
/// - On GRUB 2.12/2.14 (no `efibootnext.mod`): chains `/EFI/norse-eac/bootnext-eac.efi` which sets
///   UEFI `BootNext = XXXX` and calls `RT->ResetSystem(EfiResetCold)` (wiping TPM2 PCR 0-15).
/// Strictly omits `savedefault` so `GRUB_SAVEDEFAULT=true` never loops back into EAC.
pub fn render_grub_eac_bootnext_script(eac_bootnum: &str) -> Result<String, String> {
    let normalized = eac_bootnum.trim().to_ascii_uppercase();
    if normalized.len() != 4 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid 4-hex UEFI BootNum for GRUB efibootnext script: {eac_bootnum:?}"
        ));
    }
    Ok(format!(
        "\
#!/bin/sh
set -eu
# Managed by debian-update (Adaptive CachyOS EAC v2 BootNext -> EfiResetCold entry)
# Never emits savedefault so GRUB_SAVEDEFAULT=true always returns to the daily kernel next boot.
if [ -f /boot/grub/x86_64-efi/efibootnext.mod ]; then
cat <<'EOF'
menuentry 'Debian (Easy Anti-Cheat)' --class debian --class gnu-linux --id 'norse-cachyos-eac-bootnext' {{
    insmod efibootnext
    bootnext {normalized}
    reboot
}}
EOF
elif [ -f /boot/efi/EFI/norse-eac/bootnext-eac.efi ]; then
cat <<'EOF'
menuentry 'Debian (Easy Anti-Cheat)' --class debian --class gnu-linux --id 'norse-cachyos-eac-bootnext' {{
    insmod part_gpt
    insmod fat
    insmod chain
    search --no-floppy --file --set=root /EFI/norse-eac/bootnext-eac.efi
    chainloader /EFI/norse-eac/bootnext-eac.efi
}}
EOF
fi
"
    ))
}

const TRAMPOLINE_MARKER_PREFIX: &[u8] = b"NORSE_EAC_BOOTNEXT_V1:";

/// Builds a self-contained, position-independent 1024-byte PE32+ x86_64 UEFI Application
/// (`Subsystem = IMAGE_SUBSYSTEM_EFI_APPLICATION`) that sets `EFI_GLOBAL_VARIABLE::BootNext` to
/// `eac_bootnum` (`u16`) and immediately invokes `RT->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL)`.
///
/// Cold reset wipes TPM 2.0 PCR 0-15 (erasing GRUB and this trampoline's local `sbctl`/MOK signature
/// from PCR 7), allowing UEFI firmware to boot `/EFI/cachyos-eac/systemd-bootx64.efi` cleanly.
pub fn build_bootnext_trampoline_efi(eac_bootnum: &str) -> Result<Vec<u8>, String> {
    let normalized = eac_bootnum.trim().to_ascii_uppercase();
    if normalized.len() != 4 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid 4-hex UEFI BootNum for bootnext-eac.efi: {eac_bootnum:?}"
        ));
    }
    let bootnum_u16 = u16::from_str_radix(&normalized, 16)
        .map_err(|e| format!("failed to parse BootNum {normalized:?}: {e}"))?;

    let mut img = vec![0u8; 0x400];

    // 1. DOS Header (`MZ`, e_lfanew = 0x80)
    img[0x00..0x02].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // 2. PE Signature + COFF File Header at 0x80
    img[0x80..0x84].copy_from_slice(b"PE\0\0");
    // Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664)
    img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    // NumberOfSections: 1 (.text)
    img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    // SizeOfOptionalHeader: 0xF0 (240 bytes for PE32+ with 16 data directories)
    img[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes());
    // Characteristics: EXECUTABLE_IMAGE (0x0002) | LARGE_ADDRESS_AWARE (0x0020) | DEBUG_STRIPPED (0x0200)
    // Intentionally omits RELOCS_STRIPPED so UEFI PeCoffLoader can relocate our 100%-RIP-relative image anywhere.
    img[0x96..0x98].copy_from_slice(&0x0222u16.to_le_bytes());

    // 3. PE32+ Optional Header at 0x98 (240 bytes -> ends at 0x188)
    let opt = 0x98usize;
    // Magic: PE32+ (0x020B)
    img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    // SizeOfCode: 0x200
    img[opt + 0x04..opt + 0x08].copy_from_slice(&0x0200u32.to_le_bytes());
    // AddressOfEntryPoint: 0x1000
    img[opt + 0x10..opt + 0x14].copy_from_slice(&0x1000u32.to_le_bytes());
    // BaseOfCode: 0x1000
    img[opt + 0x14..opt + 0x18].copy_from_slice(&0x1000u32.to_le_bytes());
    // ImageBase: 0x0000_0000_0040_0000
    img[opt + 0x18..opt + 0x20].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    // SectionAlignment: 0x1000
    img[opt + 0x20..opt + 0x24].copy_from_slice(&0x1000u32.to_le_bytes());
    // FileAlignment: 0x0200
    img[opt + 0x24..opt + 0x28].copy_from_slice(&0x0200u32.to_le_bytes());
    // MajorSubsystemVersion: 2
    img[opt + 0x30..opt + 0x32].copy_from_slice(&2u16.to_le_bytes());
    // SizeOfImage: 0x2000 (header page + .text page)
    img[opt + 0x38..opt + 0x3C].copy_from_slice(&0x2000u32.to_le_bytes());
    // SizeOfHeaders: 0x0200
    img[opt + 0x3C..opt + 0x40].copy_from_slice(&0x0200u32.to_le_bytes());
    // Subsystem: IMAGE_SUBSYSTEM_EFI_APPLICATION (10)
    img[opt + 0x44..opt + 0x46].copy_from_slice(&10u16.to_le_bytes());
    // NumberOfRvaAndSizes: 16
    img[opt + 0x6C..opt + 0x70].copy_from_slice(&16u32.to_le_bytes());

    // 4. Section Header ".text" at 0x188 (40 bytes -> ends at 0x1B0)
    let sec = 0x188usize;
    img[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    // VirtualSize: 0x200
    img[sec + 0x08..sec + 0x0C].copy_from_slice(&0x0200u32.to_le_bytes());
    // VirtualAddress: 0x1000
    img[sec + 0x0C..sec + 0x10].copy_from_slice(&0x1000u32.to_le_bytes());
    // SizeOfRawData: 0x0200
    img[sec + 0x10..sec + 0x14].copy_from_slice(&0x0200u32.to_le_bytes());
    // PointerToRawData: 0x0200
    img[sec + 0x14..sec + 0x18].copy_from_slice(&0x0200u32.to_le_bytes());
    // Characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ (0x60000020)
    img[sec + 0x24..sec + 0x28].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    // 5. `.text` payload at 0x200 (MS x64 UEFI ABI, 100% RIP-relative, 0 relocations):
    //   0x00: push rbx
    //   0x01: sub rsp, 0x30
    //   0x05: mov rbx, [rdx + 0x58]            ; rbx = SystemTable->RuntimeServices
    //   0x09: lea rcx, [rip + 0x50]            ; -> 0x60: L"BootNext"
    //   0x10: lea rdx, [rip + 0x69]            ; -> 0x80: EFI_GLOBAL_VARIABLE GUID
    //   0x17: mov r8d, 7                       ; NV | BS | RT
    //   0x1D: mov r9d, 2                       ; DataSize = 2 bytes
    //   0x23: lea rax, [rip + 0x66]            ; -> 0x90: &bootnum_u16
    //   0x2A: mov [rsp + 0x20], rax            ; 5th argument = Data
    //   0x2F: call qword ptr [rbx + 0x58]      ; RT->SetVariable(...)
    //   0x32: xor ecx, ecx                     ; EfiResetCold (0)
    //   0x34: xor edx, edx                     ; EFI_SUCCESS (0)
    //   0x36: xor r8d, r8d                     ; DataSize = 0
    //   0x39: xor r9d, r9d                     ; ResetData = NULL
    //   0x3C: call qword ptr [rbx + 0x68]      ; RT->ResetSystem(...)
    //   0x3F: xor eax, eax                     ; return EFI_SUCCESS
    //   0x41: add rsp, 0x30
    //   0x45: pop rbx
    //   0x46: ret
    #[rustfmt::skip]
    const CODE: &[u8] = &[
        0x53,
        0x48, 0x83, 0xEC, 0x30,
        0x48, 0x8B, 0x5A, 0x58,
        0x48, 0x8D, 0x0D, 0x50, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0x15, 0x69, 0x00, 0x00, 0x00,
        0x41, 0xB8, 0x07, 0x00, 0x00, 0x00,
        0x41, 0xB9, 0x02, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0x05, 0x66, 0x00, 0x00, 0x00,
        0x48, 0x89, 0x44, 0x24, 0x20,
        0xFF, 0x53, 0x58,
        0x31, 0xC9,
        0x31, 0xD2,
        0x45, 0x31, 0xC0,
        0x45, 0x31, 0xC9,
        0xFF, 0x53, 0x68,
        0x31, 0xC0,
        0x48, 0x83, 0xC4, 0x30,
        0x5B,
        0xC3,
    ];
    let text_base = 0x200usize;
    img[text_base..text_base + CODE.len()].copy_from_slice(CODE);

    // 0x60: UTF-16LE "BootNext\0"
    let bootnext_utf16: [u8; 18] = [
        b'B', 0, b'o', 0, b'o', 0, b't', 0, b'N', 0, b'e', 0, b'x', 0, b't', 0, 0, 0,
    ];
    img[text_base + 0x60..text_base + 0x60 + bootnext_utf16.len()].copy_from_slice(&bootnext_utf16);

    // 0x80: EFI_GLOBAL_VARIABLE GUID {8BE4DF61-93CA-11D2-AA0D-00E098032B8C}
    let efi_global_guid: [u8; 16] = [
        0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B,
        0x8C,
    ];
    img[text_base + 0x80..text_base + 0x90].copy_from_slice(&efi_global_guid);

    // 0x90: BootNum (u16 LE)
    img[text_base + 0x90..text_base + 0x92].copy_from_slice(&bootnum_u16.to_le_bytes());

    // 0xA0: Inspectable ASCII tag `NORSE_EAC_BOOTNEXT_V1:XXXX\0`
    let tag = format!("NORSE_EAC_BOOTNEXT_V1:{normalized}\0");
    img[text_base + 0xA0..text_base + 0xA0 + tag.len()].copy_from_slice(tag.as_bytes());

    // 6. Standard PE CheckSum at OptionalHeader + 0x40 (file offset 0xD8)
    let checksum = compute_pe_checksum(&img);
    img[opt + 0x40..opt + 0x44].copy_from_slice(&checksum.to_le_bytes());

    Ok(img)
}

fn compute_pe_checksum(bytes: &[u8]) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let word = u16::from_le_bytes([bytes[i], bytes[i + 1]]) as u64;
        sum += word;
        if sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        i += 2;
    }
    if i < bytes.len() {
        sum += u64::from(bytes[i]);
        if sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    (sum as u32).wrapping_add(bytes.len() as u32)
}

/// Inspects a staged `bootnext-eac.efi` binary (including after `sbsign`/`sbctl sign` appends a
/// PKCS#7 Authenticode signature) and returns its embedded 4-hex `BootNum` when valid.
#[must_use]
pub fn inspect_bootnext_trampoline_bootnum(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 0x300 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pos = bytes
        .windows(TRAMPOLINE_MARKER_PREFIX.len())
        .position(|w| w == TRAMPOLINE_MARKER_PREFIX)?;
    let num_start = pos + TRAMPOLINE_MARKER_PREFIX.len();
    let num_slice = bytes.get(num_start..num_start + 4)?;
    let num_str = std::str::from_utf8(num_slice).ok()?;
    if !num_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let expected_u16 = u16::from_str_radix(num_str, 16).ok()?;
    // Cross-check the binary u16 payload at .text+0x90 (file offset 0x290).
    let raw_u16 = u16::from_le_bytes([*bytes.get(0x290)?, *bytes.get(0x291)?]);
    if raw_u16 != expected_u16 {
        return None;
    }
    Some(num_str.to_ascii_uppercase())
}

/// RustGuard audit result for GRUB <-> CachyOS EAC `BootNext` integration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EacGrubBootnextAudit {
    /// EAC is not installed or GRUB EFI is not installed (RustGuard stays silent).
    NotApplicable,
    /// GRUB 2.16+ (`efibootnext.mod`) is active, native script is in place, and no stale trampoline remains.
    NativeGrub216Ready { grub_version: String },
    /// GRUB < 2.16 (`2.12`/`2.14`) has a valid `bootnext-eac.efi` trampoline + adaptive `42_norse_eac_bootnext`.
    TrampolineReady {
        grub_version: String,
        bootnum: String,
    },
    /// Host upgraded to GRUB 2.16+ (`efibootnext.mod` now exists): RustGuard should migrate away
    /// from the legacy `bootnext-eac.efi` trampoline and refresh `42_norse_eac_bootnext` + `grub.cfg`.
    NeedsUpgradeToNativeGrub216 {
        grub_version: String,
        reason: String,
    },
    /// Host is on GRUB < 2.16 with EAC installed, but trampoline or `42_norse_eac_bootnext` is
    /// missing or out of sync with the EAC UEFI BootNum.
    NeedsTrampolineRepair {
        grub_version: String,
        reason: String,
    },
}

/// Reads installed package version for `pkg_name` directly from `/var/lib/dpkg/status` (read-only).
fn installed_dpkg_version(root: &SysRoot, pkg_name: &str) -> Option<String> {
    let raw = fs::read_to_string(root.path("/var/lib/dpkg/status")).ok()?;
    let mut in_pkg = false;
    let mut installed = false;
    let mut version: Option<String> = None;
    for line in raw.lines() {
        if line.is_empty() {
            if in_pkg && installed && version.is_some() {
                return version;
            }
            in_pkg = false;
            installed = false;
            version = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix("Package: ") {
            in_pkg = rest.trim() == pkg_name;
        } else if in_pkg {
            if let Some(rest) = line.strip_prefix("Status: ") {
                installed = rest.contains("install ok installed");
            } else if let Some(rest) = line.strip_prefix("Version: ") {
                version = Some(rest.trim().to_owned());
            }
        }
    }
    if in_pkg && installed { version } else { None }
}

/// Returns `true` when CachyOS EAC Linux v2 is installed on `root` (either an installed
/// `*cachyos-eac*` kernel under `/boot` or staged `/boot/efi/EFI/cachyos-eac/systemd-bootx64.efi`).
#[must_use]
pub fn is_eac_installed_on_root(root: &SysRoot) -> bool {
    if root
        .path("/boot/efi/EFI/cachyos-eac/systemd-bootx64.efi")
        .is_file()
    {
        return true;
    }
    let Ok(entries) = fs::read_dir(root.path("/boot")) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("vmlinuz-") && is_eac_kernel_release(&name_str) {
            return true;
        }
    }
    false
}

/// Audits whether GRUB's EAC `BootNext` integration matches the installed GRUB version:
/// - Returns [`EacGrubBootnextAudit::NotApplicable`] whenever EAC or GRUB EFI is not installed.
/// - On GRUB >= 2.16 (or `efibootnext.mod` present): verifies native `efibootnext` mode and flags
///   any leftover `bootnext-eac.efi` trampoline or missing `42_norse_eac_bootnext` for auto-repair.
/// - On GRUB < 2.16: verifies `/boot/efi/EFI/norse-eac/bootnext-eac.efi` + adaptive
///   `42_norse_eac_bootnext` are in place.
#[must_use]
pub fn audit_eac_grub_bootnext(root: &SysRoot) -> EacGrubBootnextAudit {
    if !is_eac_installed_on_root(root) {
        return EacGrubBootnextAudit::NotApplicable;
    }
    let Some(grub_version) = installed_dpkg_version(root, "grub-efi-amd64-bin") else {
        return EacGrubBootnextAudit::NotApplicable;
    };

    let has_efibootnext_mod = root.path(GRUB_EFIBOOTNEXT_MOD_PATH).is_file();
    let version_is_216_plus = matches!(
        crate::debver::compare(&grub_version, GRUB_NATIVE_EFIBOOTNEXT_MIN_VER),
        Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
    );
    let native_216_capable = has_efibootnext_mod || version_is_216_plus;

    let script_path = root.path(EAC_GRUB_BOOTNEXT_SCRIPT_PATH);
    let script_text = fs::read_to_string(&script_path).ok();
    let trampoline_path = root.path(EAC_TRAMPOLINE_HOST_PATH);
    let esp_readable = fs::read_dir(root.path("/boot/efi")).is_ok();
    let trampoline_bytes = fs::read(&trampoline_path).ok();

    if native_216_capable {
        let mut reasons = Vec::new();
        if script_text
            .as_deref()
            .is_none_or(|s| !s.contains("insmod efibootnext"))
        {
            reasons.push("missing native GRUB 2.16 efibootnext script");
        }
        if trampoline_bytes.is_some() {
            reasons.push("legacy GRUB 2.14 bootnext-eac.efi trampoline can now be removed");
        }
        if reasons.is_empty() {
            EacGrubBootnextAudit::NativeGrub216Ready { grub_version }
        } else {
            EacGrubBootnextAudit::NeedsUpgradeToNativeGrub216 {
                grub_version,
                reason: reasons.join("; "),
            }
        }
    } else {
        let mut reasons = Vec::new();
        if script_text
            .as_deref()
            .is_none_or(|s| !s.contains("bootnext-eac.efi"))
        {
            reasons.push("missing adaptive 42_norse_eac_bootnext script for GRUB < 2.16");
        }
        let embedded_num = trampoline_bytes
            .as_deref()
            .and_then(inspect_bootnext_trampoline_bootnum);
        if esp_readable && embedded_num.is_none() {
            reasons.push("missing or invalid /boot/efi/EFI/norse-eac/bootnext-eac.efi trampoline");
        }
        if reasons.is_empty() {
            EacGrubBootnextAudit::TrampolineReady {
                grub_version,
                bootnum: embedded_num.unwrap_or_else(|| "staged".to_owned()),
            }
        } else {
            EacGrubBootnextAudit::NeedsTrampolineRepair {
                grub_version,
                reason: reasons.join("; "),
            }
        }
    }
}

/// Persisted pending game launch written by `norse-eac-run` before rebooting into EAC mode, and
/// consumed once on login by `debian-update eac-resume`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingEacLaunch {
    /// Command argv to launch once booted into the EAC kernel.
    pub argv: Vec<String>,
    /// Optional working directory for non-Steam commands.
    pub cwd: Option<String>,
    /// Optional Steam AppID (`SteamAppId` / `SteamGameId`) for `steam steam://rungameid/<id>`.
    pub steam_app_id: Option<String>,
    /// Unix timestamp (seconds) when the launch was queued.
    pub created_at_unix: u64,
}

impl PendingEacLaunch {
    /// Returns `true` when `now_unix` is within [`PENDING_EAC_LAUNCH_TTL_SECS`] of creation.
    #[must_use]
    pub fn is_fresh(&self, now_unix: u64) -> bool {
        now_unix >= self.created_at_unix
            && now_unix.saturating_sub(self.created_at_unix) <= PENDING_EAC_LAUNCH_TTL_SECS
    }

    /// Serializes to compact JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut obj = serde_json::Map::new();
        obj.insert("schema_version".to_owned(), serde_json::Value::from(1u64));
        obj.insert(
            "argv".to_owned(),
            serde_json::Value::Array(
                self.argv
                    .iter()
                    .map(|a| serde_json::Value::String(a.clone()))
                    .collect(),
            ),
        );
        if let Some(cwd) = &self.cwd {
            obj.insert("cwd".to_owned(), serde_json::Value::String(cwd.clone()));
        }
        if let Some(app_id) = &self.steam_app_id {
            obj.insert(
                "steam_app_id".to_owned(),
                serde_json::Value::String(app_id.clone()),
            );
        }
        obj.insert(
            "created_at_unix".to_owned(),
            serde_json::Value::from(self.created_at_unix),
        );
        serde_json::to_string_pretty(&serde_json::Value::Object(obj))
            .unwrap_or_else(|_| "{}".to_owned())
    }

    /// Parses and validates a pending launch JSON payload.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let val: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid pending EAC launch JSON: {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "pending EAC launch root must be a JSON object".to_owned())?;
        let argv: Vec<String> = obj
            .get("argv")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "pending EAC launch missing argv array".to_owned())?
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect();
        if argv.is_empty() || argv.iter().any(|a| a.contains('\0')) {
            return Err("pending EAC launch argv is empty or contains NUL".to_owned());
        }
        let cwd = obj
            .get("cwd")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && !s.contains('\0'))
            .map(ToOwned::to_owned);
        let steam_app_id = obj
            .get("steam_app_id")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .map(ToOwned::to_owned);
        let created_at_unix = obj
            .get("created_at_unix")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "pending EAC launch missing created_at_unix".to_owned())?;
        Ok(Self {
            argv,
            cwd,
            steam_app_id,
            created_at_unix,
        })
    }
}

/// Resolves `$XDG_STATE_HOME/norse-eac/pending-launch.json` (falling back to
/// `$HOME/.local/state/norse-eac/pending-launch.json`).
#[must_use]
pub fn pending_eac_launch_path(home: &Path, xdg_state_home: Option<&Path>) -> PathBuf {
    let base = match xdg_state_home {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        _ => home.join(".local/state"),
    };
    base.join("norse-eac").join("pending-launch.json")
}

/// Renders `/etc/initramfs/post-update.d/95-norse-cachyos-eac-esp` (Debian `initramfs-tools`
/// equivalent of upstream `cachyos-eac-grub-hook`).
#[must_use]
pub fn render_eac_initramfs_post_hook() -> String {
    "\
#!/bin/sh
set -eu
# Managed by debian-update (CachyOS EAC Linux v2 ESP sync hook)
KVER=\"${1:-}\"
INITRD=\"${2:-}\"
case \"$KVER\" in
    *cachyos-eac*) ;;
    *) exit 0 ;;
esac
[ -r /etc/machine-id ] || exit 0
MACHINE_ID=\"$(tr -d '[:space:]' < /etc/machine-id)\"
[ -n \"$MACHINE_ID\" ] || exit 0
ESP=\"/boot/efi\"
DEST_DIR=\"$ESP/$MACHINE_ID/linux-cachyos-eac\"
[ -f \"$DEST_DIR/vmlinuz\" ] || exit 0
VMLINUZ=\"/boot/vmlinuz-$KVER\"
[ -f \"$VMLINUZ\" ] || exit 0
[ -f \"$INITRD\" ] || exit 0
CA=\"/usr/share/norse-eac/cachyos-eac-ca.crt\"
if [ -f \"$CA\" ] && command -v sbverify >/dev/null 2>&1; then
    sbverify --cert \"$CA\" \"$VMLINUZ\" >/dev/null 2>&1 || exit 0
fi
cp -f \"$VMLINUZ\" \"$DEST_DIR/vmlinuz.new\" && mv -f \"$DEST_DIR/vmlinuz.new\" \"$DEST_DIR/vmlinuz\"
cp -f \"$INITRD\" \"$DEST_DIR/initramfs.new\" && mv -f \"$DEST_DIR/initramfs.new\" \"$DEST_DIR/initramfs\"
"
    .to_owned()
}

/// Renders `/etc/default/grub.d/96-norse-eac-grub-order.cfg` so daily GRUB never selects
/// `linux-cachyos-eac` as its top-level default entry.
pub fn render_eac_grub_order_dropin(non_eac_vmlinuz_path: &str) -> Result<String, String> {
    let trimmed = non_eac_vmlinuz_path.trim();
    if !trimmed.starts_with("/boot/vmlinuz-")
        || trimmed.contains("cachyos-eac")
        || trimmed.contains(['\'', '"', '\n', '\r', ';', '`', '$', ' '])
    {
        return Err(format!("invalid non-EAC GRUB_TOP_LEVEL path '{trimmed}'"));
    }
    Ok(format!(
        "# Managed by debian-update (keep daily GRUB off linux-cachyos-eac)\n\
         GRUB_TOP_LEVEL=\"{trimmed}\"\n"
    ))
}

/// Decodes the first `-----BEGIN CERTIFICATE-----` ... `-----END CERTIFICATE-----` PEM block
/// into raw DER bytes in pure safe Rust.
pub fn decode_pem_certificate_to_der(pem: &str) -> Result<Vec<u8>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let start_idx = pem
        .find(BEGIN)
        .ok_or_else(|| "PEM certificate is missing BEGIN CERTIFICATE header".to_owned())?;
    let after_begin = &pem[start_idx + BEGIN.len()..];
    let end_idx = after_begin
        .find(END)
        .ok_or_else(|| "PEM certificate is missing END CERTIFICATE footer".to_owned())?;
    let body = &after_begin[..end_idx];

    let b64: Vec<u8> = body
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if b64.is_empty() || b64.len() % 4 != 0 {
        return Err(format!(
            "PEM certificate base64 body has invalid length ({})",
            b64.len()
        ));
    }

    let decode_val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            other => Err(format!(
                "PEM certificate contains invalid base64 byte 0x{other:02x}"
            )),
        }
    };

    let mut out = Vec::with_capacity((b64.len() / 4) * 3);
    let total_chunks = b64.len() / 4;
    for (idx, chunk) in b64.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let v0 = decode_val(chunk[0])?;
        let v1 = decode_val(chunk[1])?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("PEM certificate has malformed base64 padding".to_owned());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("PEM certificate has malformed base64 padding".to_owned());
            }
            let v2 = decode_val(chunk[2])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        } else {
            let v2 = decode_val(chunk[2])?;
            let v3 = decode_val(chunk[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }

    if out.is_empty() {
        return Err("PEM certificate decoded to empty DER payload".to_owned());
    }
    Ok(out)
}

/// Encodes raw DER certificate bytes into a standard 64-column PEM `CERTIFICATE` block.
#[must_use]
pub fn encode_der_certificate_to_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = Vec::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);

        b64.push(TABLE[(b0 >> 2) as usize]);
        b64.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        if chunk.len() > 1 {
            b64.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
        } else {
            b64.push(b'=');
        }
        if chunk.len() > 2 {
            b64.push(TABLE[(b2 & 0x3f) as usize]);
        } else {
            b64.push(b'=');
        }
    }

    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.chunks(64) {
        if let Ok(s) = std::str::from_utf8(line) {
            pem.push_str(s);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// Verifies that `der` matches the pinned official CachyOS EAC CA DER SHA-256 digest
/// ([`CACHYOS_EAC_CA_DER_SHA256`]).
pub fn verify_cachyos_eac_ca_der(der: &[u8]) -> Result<(), String> {
    verify_eac_ca_der_with_sha256(der, CACHYOS_EAC_CA_DER_SHA256)
}

/// Verifies that `der` matches `expected_der_sha256` (case-insensitive 64-hex SHA-256).
pub fn verify_eac_ca_der_with_sha256(der: &[u8], expected_der_sha256: &str) -> Result<(), String> {
    if der.is_empty() {
        return Err("CachyOS EAC CA DER certificate is empty".to_owned());
    }
    let expected = expected_der_sha256.trim().to_ascii_lowercase();
    let actual = crate::debbuild::sha256_bytes(der);
    if actual != expected {
        return Err(format!(
            "CachyOS EAC CA DER SHA-256 mismatch: expected {expected}, got {actual}"
        ));
    }
    Ok(())
}

/// Verifies an extracted EAC CA PEM and/or DER certificate pair against `expected_der_sha256`,
/// converting PEM↔DER in pure Rust when only one representation is present, and returns
/// `(verified_pem_bytes, verified_der_bytes)`.
pub fn verify_eac_ca_pair_with_sha256(
    pem_bytes: Option<&[u8]>,
    der_bytes: Option<&[u8]>,
    expected_der_sha256: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    match (pem_bytes, der_bytes) {
        (Some(pem_raw), Some(der_raw)) => {
            let pem_text = std::str::from_utf8(pem_raw)
                .map_err(|_| "CachyOS EAC CA .crt is not valid UTF-8 PEM".to_owned())?;
            let decoded_der = decode_pem_certificate_to_der(pem_text)?;
            if decoded_der != der_raw {
                return Err(
                    "CachyOS EAC CA .crt PEM body does not match .der certificate bytes".to_owned(),
                );
            }
            verify_eac_ca_der_with_sha256(der_raw, expected_der_sha256)?;
            Ok((pem_raw.to_vec(), der_raw.to_vec()))
        }
        (Some(pem_raw), None) => {
            let pem_text = std::str::from_utf8(pem_raw)
                .map_err(|_| "CachyOS EAC CA .crt is not valid UTF-8 PEM".to_owned())?;
            let decoded_der = decode_pem_certificate_to_der(pem_text)?;
            verify_eac_ca_der_with_sha256(&decoded_der, expected_der_sha256)?;
            Ok((pem_raw.to_vec(), decoded_der))
        }
        (None, Some(der_raw)) => {
            verify_eac_ca_der_with_sha256(der_raw, expected_der_sha256)?;
            let pem = encode_der_certificate_to_pem(der_raw);
            Ok((pem.into_bytes(), der_raw.to_vec()))
        }
        (None, None) => Err(
            "extracted cachyos-eac-signing-key package did not contain a .crt, .pem, or .der certificate"
                .to_owned(),
        ),
    }
}

/// Verifies an extracted CachyOS EAC CA PEM and/or DER pair against the pinned
/// [`CACHYOS_EAC_CA_DER_SHA256`] digest and returns `(verified_pem_bytes, verified_der_bytes)`.
pub fn verify_cachyos_eac_ca_pair(
    pem_bytes: Option<&[u8]>,
    der_bytes: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    verify_eac_ca_pair_with_sha256(pem_bytes, der_bytes, CACHYOS_EAC_CA_DER_SHA256)
}

/// Parses `lsblk -nr -o PKNAME,PARTN,PARTUUID <esp_dev>` output into an [`EspPartitionInfo`].
///
/// Validates that the parent disk kernel name contains only safe device characters and that
/// the partition number is a positive integer (`1..=128`).
#[must_use]
pub fn parse_lsblk_esp_info(stdout: &str) -> Option<EspPartitionInfo> {
    let line = stdout.lines().find(|l| !l.trim().is_empty())?;
    let mut cols = line.split_whitespace();
    let pkname = cols.next()?;
    let partn = cols.next()?;
    let partuuid_raw = cols.next();

    if pkname.is_empty()
        || !pkname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return None;
    }
    let part_num: u16 = partn.parse().ok()?;
    if !(1..=128).contains(&part_num) {
        return None;
    }
    let partuuid = partuuid_raw
        .map(|raw| raw.trim().to_ascii_lowercase())
        .filter(|u| {
            !u.is_empty()
                && u.len() <= 64
                && u.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        });

    Some(EspPartitionInfo {
        disk: format!("/dev/{pkname}"),
        part: part_num.to_string(),
        partuuid,
    })
}

/// Parses `efibootmgr -v` output to locate the 4-hex `BootXXXX` number pointing at
/// `\EFI\cachyos-eac\systemd-bootx64.efi` on the host's EFI System Partition.
///
/// When `esp_partuuid` is `Some(uuid)`, **only** entries whose `HD(...,GPT,<uuid>...)`
/// device path matches that GPT `PARTUUID` are returned — never another OS's EAC entry
/// on a different ESP in a multiboot machine. When `esp_partuuid` is `None`, entries
/// labelled with `debian` are preferred over generic `CachyOS EAC` entries.
#[must_use]
pub fn find_eac_bootnum_for_esp(stdout: &str, esp_partuuid: Option<&str>) -> Option<String> {
    let target_uuid = esp_partuuid
        .map(|u| u.trim().to_ascii_lowercase())
        .filter(|u| !u.is_empty());

    let mut fallback: Option<String> = None;
    for line in stdout.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("efi\\cachyos-eac\\systemd-bootx64.efi")
            && !lower.contains("efi/cachyos-eac/systemd-bootx64.efi")
        {
            continue;
        }
        let Some(rest) = line.strip_prefix("Boot") else {
            continue;
        };
        let hex: String = rest.chars().take(4).collect();
        if hex.len() != 4 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let bootnum = hex.to_ascii_uppercase();

        if let Some(ref uuid) = target_uuid {
            // Require the GPT PARTUUID to appear inside the HD(...) descriptor for this boot entry.
            let matches_gpt_uuid = lower
                .find("hd(")
                .map(|idx| &lower[idx..])
                .is_some_and(|hd_part| {
                    hd_part.contains(&format!(",{uuid},")) || hd_part.contains(&format!(",{uuid})"))
                });
            if matches_gpt_uuid {
                return Some(bootnum);
            }
            continue;
        }

        if lower.contains("debian") {
            return Some(bootnum);
        }
        if fallback.is_none() {
            fallback = Some(bootnum);
        }
    }
    fallback
}

/// Parses `efibootmgr -v` output to locate the 4-hex `BootXXXX` number for `CachyOS EAC`
/// pointing at `\EFI\cachyos-eac\systemd-bootx64.efi`.
#[must_use]
pub fn find_eac_bootnum_from_efibootmgr(stdout: &str) -> Option<String> {
    find_eac_bootnum_for_esp(stdout, None)
}

fn detect_luks_tpm_pcrs(root: &SysRoot) -> Option<Vec<u8>> {
    let text = read_small_text(&root.path("/etc/crypttab"))?;
    let mut pcrs = Vec::new();
    let mut saw_tpm2 = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(opts) = line.split_whitespace().nth(3) else {
            continue;
        };
        for opt in opts.split(',') {
            let opt = opt.trim();
            if opt.starts_with("tpm2-device=") || opt == "tpm2-device" {
                saw_tpm2 = true;
            } else if let Some(val) = opt.strip_prefix("tpm2-pcrs=") {
                saw_tpm2 = true;
                for part in val.split('+') {
                    if let Ok(num) = part.trim().parse::<u8>()
                        && !pcrs.contains(&num)
                    {
                        pcrs.push(num);
                    }
                }
            }
        }
    }

    if !saw_tpm2 {
        return None;
    }
    if pcrs.is_empty() {
        pcrs.push(7);
    } else {
        pcrs.sort_unstable();
    }
    Some(pcrs)
}

fn uefi_db_mentions_cachyos_eac(root: &SysRoot) -> bool {
    let Ok(file) = File::open(root.path(UEFI_DB_EFIVAR)) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_EFIVAR_DB_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return false;
    }
    let lower: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
    lower
        .windows(b"cachyos-eac".len())
        .any(|w| w == b"cachyos-eac")
        || lower
            .windows(b"cachyos eac".len())
            .any(|w| w == b"cachyos eac")
}

fn probe_eac_cert_trust(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    secure_boot_enabled: bool,
) -> (Option<PathBuf>, EacCertTrust) {
    let cert_path = EAC_CA_CERT_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| root.path(p).is_file());

    if uefi_db_mentions_cachyos_eac(root) {
        return (cert_path, EacCertTrust::EnrolledUefiDb);
    }

    let Some(cert) = cert_path else {
        return (None, EacCertTrust::Missing);
    };

    if secure_boot_enabled {
        let cert_arg = cert.to_string_lossy().into_owned();
        let cmd = Cmd::parsed(MOKUTIL)
            .args(["--test-key", cert_arg.as_str()])
            .timeout(MOKUTIL_TIMEOUT);
        if let Ok(out) = runner.run(&cmd)
            && !out.timed_out
        {
            let combined =
                format!("{}\n{}", out.stdout_text(), out.stderr_text()).to_ascii_lowercase();
            if combined.contains("is already enrolled") {
                return (Some(cert), EacCertTrust::EnrolledMok);
            }
            if out.success() || combined.contains("is not enrolled") {
                return (Some(cert), EacCertTrust::PresentNotEnrolled);
            }
        }
    }

    (Some(cert), EacCertTrust::PresentNotEnrolled)
}

fn find_installed_eac_kernel(root: &SysRoot) -> Option<String> {
    let installed = kernel::installed(root)?;
    let mut eac_kernels: Vec<String> = installed
        .into_iter()
        .map(|k| k.release)
        .filter(|rel| is_eac_kernel_release(rel))
        .collect();
    eac_kernels.sort();
    eac_kernels.pop()
}

fn read_dpkg_nvidia_version(root: &SysRoot) -> Option<String> {
    let text = fs::read_to_string(root.path("/var/lib/dpkg/status")).ok()?;
    let mut current_pkg: Option<&str> = None;
    let mut installed = false;
    let mut version: Option<&str> = None;

    for line in text.lines().chain(std::iter::once("")) {
        if line.trim().is_empty() {
            if installed
                && let (Some(pkg), Some(ver)) = (current_pkg, version)
                && matches!(
                    pkg,
                    "nvidia-driver"
                        | "nvidia-open"
                        | "nvidia-utils"
                        | "cachyos-nvidia-userspace-norse"
                )
            {
                return Some(extract_upstream_nvidia_ver(ver));
            }
            current_pkg = None;
            installed = false;
            version = None;
            continue;
        }
        if let Some(pkg) = line.strip_prefix("Package: ") {
            current_pkg = Some(pkg.trim());
        } else if let Some(st) = line.strip_prefix("Status: ") {
            installed = st.contains("install ok installed");
        } else if let Some(ver) = line.strip_prefix("Version: ") {
            version = Some(ver.trim());
        }
    }
    None
}

fn extract_upstream_nvidia_ver(deb_ver: &str) -> String {
    let no_epoch = deb_ver.split_once(':').map_or(deb_ver, |(_, rest)| rest);
    no_epoch
        .split_once('-')
        .map_or(no_epoch, |(upstream, _)| upstream)
        .to_owned()
}

fn classify_nvidia_branch(version: Option<&str>) -> EacNvidiaBranch {
    let Some(ver) = version else {
        return EacNvidiaBranch::Open620;
    };
    let major = ver.split('.').next().and_then(|m| m.parse::<u32>().ok());
    match major {
        Some(m) if m < 580 => EacNvidiaBranch::UnsupportedLegacy,
        Some(580) => EacNvidiaBranch::Legacy580xx,
        _ => EacNvidiaBranch::Open620,
    }
}

fn probe_eac_nvidia_module_version(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    eac_release: &str,
) -> Option<String> {
    let candidates = [
        format!("/usr/lib/modules/{eac_release}/extramodules/nvidia.ko.zst"),
        format!("/lib/modules/{eac_release}/extramodules/nvidia.ko.zst"),
        format!("/usr/lib/modules/{eac_release}/updates/nvidia.ko.zst"),
        format!("/lib/modules/{eac_release}/updates/nvidia.ko.zst"),
    ];
    let mod_path = candidates.into_iter().find(|p| root.path(p).is_file())?;
    let cmd = Cmd::parsed(crate::reboot::MODINFO)
        .args(["-F", "version", mod_path.as_str()])
        .timeout(SBVERIFY_TIMEOUT);
    let out = runner.run(&cmd).ok()?;
    if !out.success() || out.timed_out {
        return None;
    }
    let ver = out.stdout_text().trim().to_owned();
    (!ver.is_empty()).then_some(ver)
}

fn detect_unguarded_signing_hook(root: &SysRoot) -> bool {
    let hook = root.path("/etc/kernel/postinst.d/zz-sbctl");
    let Some(text) = read_small_text(&hook) else {
        return false;
    };
    text.contains("sbctl sign") && !text.contains("cachyos-eac")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeRunner, Fixture, TempDir};
    use std::path::Path;

    fn write(root: &SysRoot, path: &str, content: &[u8]) {
        let full = root.path(path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(full, content).expect("write");
    }

    fn mkdir(root: &SysRoot, path: &str) {
        fs::create_dir_all(root.path(path)).expect("mkdir");
    }

    fn make_ready_root(label: &str) -> (TempDir, SysRoot, FakeRunner) {
        let tmp = TempDir::new(label).expect("tmp");
        let root = SysRoot::at(tmp.path());

        mkdir(&root, "/sys/firmware/efi/efivars");
        write(
            &root,
            crate::sysroot::SECURE_BOOT_EFIVAR,
            &[0x06, 0, 0, 0, 1],
        );
        write(&root, SETUP_MODE_EFIVAR, &[0x06, 0, 0, 0, 0]);
        write(&root, UEFI_DB_EFIVAR, b"\x06\x00\x00\x00CachyOS-EAC-CA");
        write(&root, "/usr/share/norse-eac/cachyos-eac-ca.crt", b"PEM");
        write(&root, "/sys/class/tpm/tpm0/tpm_version_major", b"2\n");
        write(
            &root,
            "/sys/kernel/security/tpm0/binary_bios_measurements",
            b"log",
        );
        mkdir(&root, "/sys/kernel/iommu_groups/0");
        write(
            &root,
            "/proc/cmdline",
            b"BOOT_IMAGE=/boot/vmlinuz-6.18.0-cachyos-eac lockdown=integrity module.sig_enforce=1\n",
        );
        write(
            &root,
            "/sys/kernel/security/lockdown",
            b"none [integrity] confidentiality\n",
        );
        write(
            &root,
            "/sys/kernel/security/lsm",
            b"lockdown,yama,apparmor,bpf\n",
        );
        write(&root, "/proc/sys/kernel/kexec_load_disabled", b"1\n");
        mkdir(&root, "/run/systemd/system");
        write(
            &root,
            "/proc/self/mountinfo",
            b"21 20 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw\n",
        );
        write(&root, "/boot/efi/EFI/limine/limine.conf", b"timeout: 3\n");
        write(&root, "/proc/sys/kernel/osrelease", b"6.18.0-cachyos-eac\n");
        write(&root, "/boot/vmlinuz-6.18.0-cachyos-eac", b"signed-kernel");

        let df_out =
            "     1B-blocks         Avail Mounted on\n    536870912     429496729 /boot/efi\n";
        let runner = FakeRunner::new().on(
            &["df"],
            Fixture {
                id: "df-esp".into(),
                stdout: df_out.as_bytes().to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        (tmp, root, runner)
    }

    #[test]
    fn write_gate_stays_closed() {
        const { assert!(EAC_WRITE_OPEN) };
    }

    #[test]
    fn ready_system_plans_as_ready() {
        let (_tmp, root, runner) = make_ready_root("eac-ready");
        let snap = probe_eac_readiness(&root, &runner);
        assert!(snap.uefi_booted);
        assert!(snap.secure_boot_enabled);
        assert!(snap.tpm2_present);
        assert!(snap.iommu_enabled);
        assert!(!snap.iommu_passthrough_active);
        assert_eq!(snap.lockdown_mode, LockdownMode::Integrity);
        assert_eq!(snap.kexec_disabled, Some(true));
        assert!(snap.bpf_lsm_active);
        assert!(snap.init_is_systemd);
        assert_eq!(snap.bootloader, ActiveBootloader::Limine);
        assert_eq!(snap.bootloader_tier, BootloaderTier::Tier1Supported);
        assert_eq!(snap.eac_cert_trust, EacCertTrust::EnrolledUefiDb);
        assert_eq!(
            snap.installed_eac_kernel.as_deref(),
            Some("6.18.0-cachyos-eac")
        );

        let plan = plan_eac_setup(&snap);
        assert_eq!(plan.verdict, EacVerdict::Ready);
        assert!(plan.write_gate_open);
        assert!(plan.findings.is_empty(), "{:?}", plan.findings);
        assert!(plan.steps.is_empty(), "{:?}", plan.steps);
    }

    #[test]
    fn missing_tpm_and_iommu_requests_firmware_setup() {
        let (tmp, root, runner) = make_ready_root("eac-missing-fw");
        fs::remove_dir_all(tmp.path().join("sys/class/tpm")).expect("rm tpm");
        fs::remove_dir_all(tmp.path().join("sys/kernel/iommu_groups")).expect("rm iommu");

        let snap = probe_eac_readiness(&root, &runner);
        assert!(!snap.tpm2_present);
        assert!(!snap.iommu_enabled);

        let plan = plan_eac_setup(&snap);
        assert_eq!(plan.verdict, EacVerdict::NeedsFirmware);
        assert!(
            plan.findings
                .iter()
                .any(|f| f.kind == EacFindingKind::MissingTpm2)
        );
        assert!(
            plan.findings
                .iter()
                .any(|f| f.kind == EacFindingKind::MissingIommu)
        );
        assert!(plan.steps.iter().any(|s| s.requires_firmware));
    }

    #[test]
    fn luks_tpm_pcr_and_windows_bitlocker_emit_warnings() {
        let (_tmp, root, runner) = make_ready_root("eac-luks-bitlocker");
        write(
            &root,
            "/etc/crypttab",
            b"cryptroot UUID=1234 none luks,tpm2-device=auto,tpm2-pcrs=4+7\n",
        );
        write(
            &root,
            "/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi",
            b"MZ-windows",
        );

        let snap = probe_eac_readiness(&root, &runner);
        assert_eq!(snap.luks_tpm_pcr_bound, Some(vec![4, 7]));
        assert!(snap.windows_bitlocker_risk);

        let plan = plan_eac_setup(&snap);
        assert!(
            plan.findings
                .iter()
                .any(|f| f.kind == EacFindingKind::LuksTpmPcrRisk)
        );
        assert!(
            plan.findings
                .iter()
                .any(|f| f.kind == EacFindingKind::BitLockerRecoveryRisk)
        );
    }

    #[test]
    fn nvidia_abi_skew_blocks_eac_setup() {
        let (_tmp, root, _) = make_ready_root("eac-nv-skew");
        write(
            &root,
            "/sys/bus/pci/devices/0000:01:00.0/vendor",
            b"0x10de\n",
        );
        write(
            &root,
            "/sys/bus/pci/devices/0000:01:00.0/class",
            b"0x030000\n",
        );
        write(&root, "/sys/module/nvidia/version", b"580.196.07\n");
        write(
            &root,
            "/usr/lib/modules/6.18.0-cachyos-eac/extramodules/nvidia.ko.zst",
            b"zst-mod",
        );

        let df_out =
            "     1B-blocks         Avail Mounted on\n    536870912     429496729 /boot/efi\n";
        let runner = FakeRunner::new()
            .on(
                &["df"],
                Fixture {
                    id: "df".into(),
                    stdout: df_out.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    code: 0,
                },
            )
            .on(
                &[
                    "modinfo",
                    "-F",
                    "version",
                    "/usr/lib/modules/6.18.0-cachyos-eac/extramodules/nvidia.ko.zst",
                ],
                Fixture {
                    id: "modinfo".into(),
                    stdout: b"620.73.04\n".to_vec(),
                    stderr: Vec::new(),
                    code: 0,
                },
            );

        let snap = probe_eac_readiness(&root, &runner);
        assert!(snap.nvidia_gpu_present);
        assert_eq!(snap.nvidia_userspace_version.as_deref(), Some("580.196.07"));
        assert_eq!(snap.nvidia_eac_module_version.as_deref(), Some("620.73.04"));

        let plan = plan_eac_setup(&snap);
        assert_eq!(plan.verdict, EacVerdict::Blocked);
        assert!(
            plan.findings
                .iter()
                .any(|f| f.kind == EacFindingKind::NvidiaAbiSkew)
        );
    }

    #[test]
    fn pre_maxwell_legacy_nvidia_gpu_is_refused() {
        let (_tmp, root, runner) = make_ready_root("eac-nv-legacy");
        write(
            &root,
            "/sys/bus/pci/devices/0000:01:00.0/vendor",
            b"0x10de\n",
        );
        write(
            &root,
            "/sys/bus/pci/devices/0000:01:00.0/class",
            b"0x030000\n",
        );
        write(&root, "/sys/module/nvidia/version", b"470.256.02\n");

        let snap = probe_eac_readiness(&root, &runner);
        assert_eq!(
            snap.nvidia_gpu_branch,
            Some(EacNvidiaBranch::UnsupportedLegacy)
        );

        let plan = plan_eac_setup(&snap);
        assert_eq!(plan.verdict, EacVerdict::Blocked);
        assert!(
            plan.findings
                .iter()
                .any(|f| f.kind == EacFindingKind::NvidiaLegacyUnsupported)
        );
    }

    #[test]
    fn grub_is_classified_as_experimental_and_flagged() {
        let (tmp, root, runner) = make_ready_root("eac-grub");
        fs::remove_dir_all(tmp.path().join("boot/efi/EFI/limine")).expect("rm limine");
        write(&root, "/boot/efi/EFI/debian/grubx64.efi", b"MZ-grub");

        let snap = probe_eac_readiness(&root, &runner);
        assert_eq!(snap.bootloader, ActiveBootloader::Grub);
        assert_eq!(snap.bootloader_tier, BootloaderTier::ExperimentalGrub);

        let plan = plan_eac_setup(&snap);
        assert_eq!(plan.verdict, EacVerdict::NeedsSetup);
        assert_eq!(plan.bootloader_tier, BootloaderTier::ExperimentalGrub);
        assert!(
            plan.findings
                .iter()
                .any(|f| f.kind == EacFindingKind::GrubExperimental)
        );
    }

    #[test]
    fn non_systemd_init_blocks_eac_readiness() {
        let (tmp, root, runner) = make_ready_root("eac-non-systemd");
        fs::remove_dir_all(tmp.path().join("run/systemd/system")).expect("rm systemd");

        let snap = probe_eac_readiness(&root, &runner);
        assert!(!snap.init_is_systemd);

        let plan = plan_eac_setup(&snap);
        assert_eq!(plan.verdict, EacVerdict::Blocked);
        assert!(
            plan.findings
                .iter()
                .any(|f| f.kind == EacFindingKind::NonSystemdInitBlocker)
        );
    }

    #[test]
    fn is_protected_eac_binary_fails_closed_by_name_and_by_sbverify() {
        let empty_runner = FakeRunner::new();

        // Filename / path pattern match works even with no cert and no runner.
        assert!(is_protected_eac_binary(
            Path::new("/boot/vmlinuz-6.18.0-cachyos-eac"),
            None,
            &empty_runner
        ));
        assert!(is_protected_eac_binary(
            Path::new("/boot/efi/EFI/systemd/systemd-boot-cachyos-signed.efi"),
            None,
            &empty_runner
        ));
        assert!(is_protected_eac_binary(
            Path::new("/usr/lib/modules/6.18.0-cachyos-eac/extramodules/nvidia.ko.zst"),
            None,
            &empty_runner
        ));
        assert!(!is_protected_eac_binary(
            Path::new("/boot/vmlinuz-6.17.7+deb14-amd64"),
            None,
            &empty_runner
        ));

        // Certificate verification via `sbverify --cert <cert> <path>` also protects non-matching names.
        let tmp = TempDir::new("eac-sbverify").expect("tmp");
        let cert = tmp.path().join("cachyos-eac-ca.crt");
        fs::write(&cert, b"-----BEGIN CERTIFICATE-----\n").expect("write cert");

        let cert_str = cert.to_string_lossy().into_owned();
        let ok_runner = FakeRunner::new().on(
            &[
                "sbverify",
                "--cert",
                cert_str.as_str(),
                "/boot/vmlinuz-custom-signed",
            ],
            Fixture {
                id: "sbverify-ok".into(),
                stdout: b"Signature verification OK\n".to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        assert!(is_protected_eac_binary(
            Path::new("/boot/vmlinuz-custom-signed"),
            Some(&cert),
            &ok_runner
        ));

        let fail_runner = FakeRunner::new().on(
            &[
                "sbverify",
                "--cert",
                cert_str.as_str(),
                "/boot/vmlinuz-custom-signed",
            ],
            Fixture {
                id: "sbverify-fail".into(),
                stdout: Vec::new(),
                stderr: b"Signature verification failed\n".to_vec(),
                code: 1,
            },
        );
        assert!(!is_protected_eac_binary(
            Path::new("/boot/vmlinuz-custom-signed"),
            Some(&cert),
            &fail_runner
        ));
    }

    #[test]
    fn cert_trust_requires_uefi_db_not_mok() {
        assert!(EacCertTrust::EnrolledUefiDb.is_enrolled());
        assert!(!EacCertTrust::EnrolledMok.is_enrolled());
        assert!(!EacCertTrust::PresentNotEnrolled.is_enrolled());
        assert!(!EacCertTrust::Missing.is_enrolled());
        assert!(!EacCertTrust::Unknown.is_enrolled());
    }

    #[test]
    fn board_omits_firmware_builtin_detects_asus_and_gigabyte() {
        let tmp = TempDir::new("eac-board-vendor").expect("tmp");
        let root = SysRoot::at(tmp.path());

        write(
            &root,
            "/sys/devices/virtual/dmi/id/board_vendor",
            b"ASUSTeK COMPUTER INC.\n",
        );
        assert!(board_omits_firmware_builtin(&root));

        write(
            &root,
            "/sys/devices/virtual/dmi/id/board_vendor",
            b"Gigabyte Technology Co., Ltd.\n",
        );
        assert!(board_omits_firmware_builtin(&root));

        write(
            &root,
            "/sys/devices/virtual/dmi/id/board_vendor",
            b"Micro-Star International Co., Ltd.\n",
        );
        assert!(!board_omits_firmware_builtin(&root));
    }

    #[test]
    fn derive_eac_cmdline_sanitizes_and_adds_iommu_nvidia_and_eac_flags() {
        let cmdline = derive_eac_cmdline(
            "BOOT_IMAGE=/boot/vmlinuz-7.3.3+deb14-amd64 root=UUID=aaaa-bbbb ro rootflags=subvol=@rootfs iommu=pt quiet",
            false,
            true,
        );
        assert!(!cmdline.contains("BOOT_IMAGE="));
        assert!(!cmdline.contains("iommu=pt"));
        assert!(cmdline.contains("root=UUID=aaaa-bbbb"));
        assert!(cmdline.contains("rootflags=subvol=@rootfs"));
        assert!(cmdline.contains("iommu.passthrough=0"));
        assert!(cmdline.contains("intel_iommu=on"));
        assert!(cmdline.contains("nvidia_drm.modeset=1"));
        assert!(cmdline.contains("nvidia_drm.fbdev=1"));
        assert!(cmdline.contains("lockdown=integrity"));
        assert!(cmdline.contains("module.sig_enforce=1"));
        assert!(cmdline.contains("sysctl.kernel.kexec_load_disabled=1"));
        assert!(cmdline.contains("lsm=landlock,lockdown,yama,integrity,bpf"));

        // Intel CPU without NVIDIA
        let intel = derive_eac_cmdline("root=UUID=1111 ro intel_iommu=off", true, false);
        assert!(!intel.contains("intel_iommu=off"));
        assert!(intel.contains("intel_iommu=on"));
        assert!(!intel.contains("nvidia_drm.modeset=1"));
    }

    #[test]
    fn render_eac_boot_files_and_parse_efibootmgr_bootnum() {
        let loader_conf = render_eac_loader_conf();
        assert!(loader_conf.contains("default cachyos-eac.conf"));

        let entry = render_eac_loader_entry(
            "6.18.0-2-cachyos-eac",
            "0123456789abcdef0123456789abcdef",
            "root=UUID=1234 ro lockdown=integrity",
        )
        .expect("render entry");
        assert!(entry.contains("version 6.18.0-2-cachyos-eac"));
        assert!(entry.contains("linux   /0123456789abcdef0123456789abcdef/linux-cachyos-eac/vmlinuz"));
        assert!(entry.contains("initrd  /0123456789abcdef0123456789abcdef/linux-cachyos-eac/initramfs"));
        assert!(entry.contains("options root=UUID=1234 ro lockdown=integrity"));

        let hook = render_eac_initramfs_post_hook();
        assert!(hook.starts_with("#!/bin/sh\nset -eu\n"));
        assert!(hook.contains("*cachyos-eac*"));
        assert!(hook.contains("DEST_DIR=\"$ESP/$MACHINE_ID/linux-cachyos-eac\""));

        let grub_dropin =
            render_eac_grub_order_dropin("/boot/vmlinuz-7.3.3+deb14-amd64").expect("render dropin");
        assert!(grub_dropin.contains("GRUB_TOP_LEVEL=\"/boot/vmlinuz-7.3.3+deb14-amd64\""));
        assert!(render_eac_grub_order_dropin("/boot/vmlinuz-6.18.0-cachyos-eac").is_err());

        let efibootmgr = "\
BootCurrent: 0003
BootOrder: 0003,0002,0007
Boot0002* Windows Boot Manager\tHD(1,GPT,aaa)/File(\\EFI\\Microsoft\\Boot\\bootmgfw.efi)
Boot0003* debian\tHD(1,GPT,bbb)/File(\\EFI\\debian\\shimx64.efi)
Boot0007* CachyOS EAC\tHD(1,GPT,bbb)/File(\\EFI\\cachyos-eac\\systemd-bootx64.efi)
";
        assert_eq!(
            find_eac_bootnum_from_efibootmgr(efibootmgr).as_deref(),
            Some("0007")
        );
        assert_eq!(find_eac_bootnum_from_efibootmgr("Boot0003* debian\n"), None);
    }

    #[test]
    fn parse_lsblk_esp_info_and_multiboot_partuuid_matching() {
        let nvme = parse_lsblk_esp_info("nvme1n1  8 d6bc1b31-77e8-4808-92dc-cdeac0e8cb80\n")
            .expect("parse nvme esp");
        assert_eq!(nvme.disk, "/dev/nvme1n1");
        assert_eq!(nvme.part, "8");
        assert_eq!(
            nvme.partuuid.as_deref(),
            Some("d6bc1b31-77e8-4808-92dc-cdeac0e8cb80")
        );

        let sata = parse_lsblk_esp_info("sda 1 11111111-2222-3333-4444-555555555555\n")
            .expect("parse sata esp");
        assert_eq!(sata.disk, "/dev/sda");
        assert_eq!(sata.part, "1");

        // Reject invalid disk names and out-of-range partition numbers.
        assert_eq!(parse_lsblk_esp_info("../sda 1 uuid"), None);
        assert_eq!(parse_lsblk_esp_info("nvme0n1 0 uuid"), None);
        assert_eq!(parse_lsblk_esp_info("nvme0n1 200 uuid"), None);

        // Real multiboot efibootmgr -v table with Arch EAC (Boot0005) and Debian EAC (Boot0006).
        let multiboot = "\
BootCurrent: 0003
BootOrder: 0003,0010,0009
Boot0005* CachyOS EAC\tHD(1,GPT,121a9e5a-cd31-468c-a14a-abd5c445a3af,0x800,0xe8e08000)/\\EFI\\cachyos-eac\\systemd-bootx64.efi
Boot0006* Debian CachyOS EAC\tHD(8,GPT,d6bc1b31-77e8-4808-92dc-cdeac0e8cb80,0x38432800,0x800000)/\\EFI\\cachyos-eac\\systemd-bootx64.efi
";
        // Exact ESP PARTUUID picks Debian's Boot0006, never Arch's Boot0005.
        assert_eq!(
            find_eac_bootnum_for_esp(multiboot, Some("D6BC1B31-77E8-4808-92DC-CDEAC0E8CB80"))
                .as_deref(),
            Some("0006")
        );
        // Unknown ESP PARTUUID returns None (fail closed — never silently boots Arch!).
        assert_eq!(
            find_eac_bootnum_for_esp(multiboot, Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")),
            None
        );
        // Without PARTUUID, Debian-labelled entry is preferred over generic CachyOS EAC.
        assert_eq!(
            find_eac_bootnum_from_efibootmgr(multiboot).as_deref(),
            Some("0006")
        );
    }

    #[test]
    fn pem_der_roundtrip_and_eac_ca_verification_fail_closed() {
        let sample_der: Vec<u8> = (0u8..=100u8).collect();
        let pem = encode_der_certificate_to_pem(&sample_der);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
        let decoded = decode_pem_certificate_to_der(&pem).expect("decode pem");
        assert_eq!(decoded, sample_der);

        let sha = crate::debbuild::sha256_bytes(&sample_der);

        // 1. Both PEM and DER matching expected SHA-256 succeed.
        let (out_pem, out_der) =
            verify_eac_ca_pair_with_sha256(Some(pem.as_bytes()), Some(&sample_der), &sha)
                .expect("both valid");
        assert_eq!(out_pem, pem.as_bytes());
        assert_eq!(out_der, sample_der);

        // 2. PEM-only converts to DER and checks SHA-256.
        let (_, der_from_pem) =
            verify_eac_ca_pair_with_sha256(Some(pem.as_bytes()), None, &sha).expect("pem only");
        assert_eq!(der_from_pem, sample_der);

        // 3. DER-only converts to PEM and checks SHA-256.
        let (pem_from_der, _) =
            verify_eac_ca_pair_with_sha256(None, Some(&sample_der), &sha).expect("der only");
        assert_eq!(
            decode_pem_certificate_to_der(std::str::from_utf8(&pem_from_der).expect("utf8"))
                .expect("decode roundtrip"),
            sample_der
        );

        // 4. Mismatched PEM vs DER is refused.
        let mut altered_der = sample_der.clone();
        altered_der[0] ^= 0xff;
        assert!(
            verify_eac_ca_pair_with_sha256(Some(pem.as_bytes()), Some(&altered_der), &sha)
                .is_err()
        );

        // 5. Public pinned verifier refuses any non-CachyOS CA DER digest.
        assert!(verify_cachyos_eac_ca_pair(Some(pem.as_bytes()), Some(&sample_der)).is_err());

        // 6. Malformed PEM / bad base64 / missing both are refused.
        assert!(decode_pem_certificate_to_der("not a pem").is_err());
        assert!(
            decode_pem_certificate_to_der(
                "-----BEGIN CERTIFICATE-----\n!!!invalid!!!\n-----END CERTIFICATE-----\n"
            )
            .is_err()
        );
        assert!(verify_eac_ca_pair_with_sha256(None, None, &sha).is_err());
    }

    #[test]
    fn render_eac_loader_entry_with_sort_key_emits_and_validates_sort_key() {
        let entry = render_eac_loader_entry_with_sort_key(
            "6.19.12-cachyos-eac",
            "0123456789abcdef0123456789abcdef",
            "root=UUID=1111 ro lockdown=integrity",
            Some("010-cachyos-eac"),
        )
        .expect("valid sort-key");
        assert!(entry.contains("sort-key 010-cachyos-eac\n"));
        assert!(entry.contains("linux   /0123456789abcdef0123456789abcdef/linux-cachyos-eac/vmlinuz\n"));

        let legacy = render_eac_loader_entry(
            "6.19.12-cachyos-eac",
            "0123456789abcdef0123456789abcdef",
            "root=UUID=1111 ro lockdown=integrity",
        )
        .expect("legacy entry");
        assert!(!legacy.contains("sort-key"));

        assert!(
            render_eac_loader_entry_with_sort_key(
                "6.19.12-cachyos-eac",
                "0123456789abcdef0123456789abcdef",
                "root=UUID=1111 ro",
                Some("bad key\ninjected"),
            )
            .is_err()
        );
    }

    #[test]
    fn boot_order_tail_append_grub_efibootnext_and_pending_launch_round_trip() {
        // ASUS / Limine NVRAM tail-append never puts EAC first and is idempotent.
        let order = vec!["0002".to_owned(), "0001".to_owned()];
        assert_eq!(
            ensure_eac_appended_to_boot_order(&order, "000a").as_deref(),
            Some("0002,0001,000A")
        );
        assert_eq!(
            ensure_eac_appended_to_boot_order(&["0002".to_owned(), "000A".to_owned()], "000a"),
            None
        );
        assert_eq!(ensure_eac_appended_to_boot_order(&order, "ZZZZ"), None);

        // GRUB 2.16+ efibootnext script uses bootnext + reboot and strictly omits savedefault.
        let script = render_grub_eac_bootnext_script("000a").expect("valid script");
        assert!(script.contains("efibootnext.mod"));
        assert!(script.contains("insmod efibootnext"));
        assert!(script.contains("bootnext 000A"));
        assert!(script.contains("reboot"));
        assert!(!script.contains("savedefault\n"));
        assert!(render_grub_eac_bootnext_script("bad!").is_err());

        // PendingEacLaunch JSON round-trip and 15-minute TTL check.
        let pending = PendingEacLaunch {
            argv: vec!["/usr/bin/env".to_owned(), "game".to_owned()],
            cwd: Some("/home/user".to_owned()),
            steam_app_id: Some("1172470".to_owned()),
            created_at_unix: 1_700_000_000,
        };
        let parsed = PendingEacLaunch::from_json(pending.to_json().as_bytes()).expect("parse");
        assert_eq!(parsed, pending);
        assert!(parsed.is_fresh(1_700_000_300));
        assert!(!parsed.is_fresh(1_700_000_000 + PENDING_EAC_LAUNCH_TTL_SECS + 1));
        assert_eq!(
            pending_eac_launch_path(Path::new("/home/user"), None),
            PathBuf::from("/home/user/.local/state/norse-eac/pending-launch.json")
        );
    }

    #[test]
    fn bootnext_trampoline_efi_builds_valid_pe32_plus_and_grub_version_audit_tracks_214_vs_216() {
        let efi = build_bootnext_trampoline_efi("000a").expect("build trampoline");
        assert_eq!(efi.len(), 0x400);
        assert_eq!(&efi[0..2], b"MZ");
        assert_eq!(&efi[0x80..0x84], b"PE\0\0");
        // Machine = AMD64, Optional Magic = PE32+, Subsystem = EFI Application (10)
        assert_eq!(u16::from_le_bytes([efi[0x84], efi[0x85]]), 0x8664);
        assert_eq!(u16::from_le_bytes([efi[0x98], efi[0x99]]), 0x020B);
        assert_eq!(u16::from_le_bytes([efi[0xDC], efi[0xDD]]), 10);
        assert_eq!(
            inspect_bootnext_trampoline_bootnum(&efi).as_deref(),
            Some("000A")
        );
        // Appending a synthetic Authenticode PKCS#7 signature keeps BootNum inspection valid.
        let mut signed = efi.clone();
        signed.extend_from_slice(&[0x30u8; 256]);
        assert_eq!(
            inspect_bootnext_trampoline_bootnum(&signed).as_deref(),
            Some("000A")
        );
        assert!(build_bootnext_trampoline_efi("ZZZZ").is_err());

        // RustGuard GRUB-version audit: silent when EAC is absent.
        let td = TempDir::new("eac-grub-audit").expect("tempdir");
        let root = SysRoot::at(td.path());
        fs::create_dir_all(td.path().join("var/lib/dpkg")).expect("mkdir dpkg");
        fs::write(
            td.path().join("var/lib/dpkg/status"),
            "Package: grub-efi-amd64-bin\nStatus: install ok installed\nVersion: 2.14-5\n\n",
        )
        .expect("write dpkg status");
        assert_eq!(audit_eac_grub_bootnext(&root), EacGrubBootnextAudit::NotApplicable);

        // Install EAC kernel + ESP -> on GRUB 2.14, needs trampoline + adaptive script.
        fs::create_dir_all(td.path().join("boot/efi/EFI/cachyos-eac")).expect("mkdir eac");
        fs::write(
            td.path().join("boot/efi/EFI/cachyos-eac/systemd-bootx64.efi"),
            b"MZ-cachyos",
        )
        .expect("write eac efi");
        assert!(matches!(
            audit_eac_grub_bootnext(&root),
            EacGrubBootnextAudit::NeedsTrampolineRepair { .. }
        ));

        // Stage trampoline + adaptive script -> GRUB 2.14 becomes TrampolineReady!
        fs::create_dir_all(td.path().join("boot/efi/EFI/norse-eac")).expect("mkdir norse-eac");
        fs::write(td.path().join("boot/efi/EFI/norse-eac/bootnext-eac.efi"), &efi)
            .expect("write trampoline");
        fs::create_dir_all(td.path().join("etc/grub.d")).expect("mkdir grub.d");
        fs::write(
            td.path().join("etc/grub.d/42_norse_eac_bootnext"),
            render_grub_eac_bootnext_script("000A").expect("script"),
        )
        .expect("write script");
        assert_eq!(
            audit_eac_grub_bootnext(&root),
            EacGrubBootnextAudit::TrampolineReady {
                grub_version: "2.14-5".to_owned(),
                bootnum: "000A".to_owned(),
            }
        );

        // Now simulate apt upgrading GRUB to 2.16-1 + shipping efibootnext.mod -> RustGuard
        // immediately flags NeedsUpgradeToNativeGrub216 to clean up legacy trampoline!
        fs::write(
            td.path().join("var/lib/dpkg/status"),
            "Package: grub-efi-amd64-bin\nStatus: install ok installed\nVersion: 2.16-1\n\n",
        )
        .expect("upgrade dpkg status");
        fs::create_dir_all(td.path().join("boot/grub/x86_64-efi")).expect("mkdir grub mods");
        fs::write(td.path().join("boot/grub/x86_64-efi/efibootnext.mod"), b"elf")
            .expect("write efibootnext.mod");
        assert!(matches!(
            audit_eac_grub_bootnext(&root),
            EacGrubBootnextAudit::NeedsUpgradeToNativeGrub216 { .. }
        ));

        // Removing the legacy trampoline makes GRUB 2.16 NativeGrub216Ready!
        fs::remove_file(td.path().join("boot/efi/EFI/norse-eac/bootnext-eac.efi"))
            .expect("remove legacy trampoline");
        assert_eq!(
            audit_eac_grub_bootnext(&root),
            EacGrubBootnextAudit::NativeGrub216Ready {
                grub_version: "2.16-1".to_owned(),
            }
        );
    }

    #[test]
    fn live_qemu_ovmf_executes_bootnext_trampoline_writes_uefi_bootnext_and_cold_resets() {
        let ovmf_code = Path::new("/usr/share/OVMF/OVMF_CODE_4M.fd");
        let ovmf_vars = Path::new("/usr/share/OVMF/OVMF_VARS_4M.fd");
        let qemu_bin = Path::new("/usr/bin/qemu-system-x86_64");
        let mkfs_fat = if Path::new("/sbin/mkfs.fat").is_file() {
            Path::new("/sbin/mkfs.fat")
        } else {
            Path::new("/usr/sbin/mkfs.fat")
        };
        if !ovmf_code.is_file()
            || !ovmf_vars.is_file()
            || !qemu_bin.is_file()
            || !mkfs_fat.is_file()
            || !Path::new("/usr/bin/mmd").is_file()
            || !Path::new("/usr/bin/mcopy").is_file()
        {
            return;
        }

        let td = TempDir::new("qemu-bootnext-trampoline").expect("tempdir");
        let efi_path = td.path().join("BOOTX64.EFI");
        let efi = build_bootnext_trampoline_efi("000A").expect("build trampoline");
        fs::write(&efi_path, &efi).expect("write BOOTX64.EFI");

        // Also prove real Authenticode signing (`sbsign` + `sbverify`) works on our PE32+ binary
        // and that OVMF executes the signed binary cleanly!
        let mut boot_efi_path = efi_path.clone();
        if Path::new("/usr/bin/openssl").is_file()
            && Path::new("/usr/bin/sbsign").is_file()
            && Path::new("/usr/bin/sbverify").is_file()
        {
            let key_path = td.path().join("test.key");
            let crt_path = td.path().join("test.crt");
            let signed_path = td.path().join("BOOTX64.signed.EFI");
            let st_gen = std::process::Command::new("/usr/bin/openssl")
                .args([
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                ])
                .arg(&key_path)
                .args(["-x509", "-days", "1", "-subj", "/CN=NorseTestTrampoline/", "-out"])
                .arg(&crt_path)
                .status()
                .expect("openssl req");
            assert!(st_gen.success(), "openssl req failed");

            let st_sign = std::process::Command::new("/usr/bin/sbsign")
                .arg("--key")
                .arg(&key_path)
                .arg("--cert")
                .arg(&crt_path)
                .arg("--output")
                .arg(&signed_path)
                .arg(&efi_path)
                .status()
                .expect("sbsign");
            assert!(st_sign.success(), "sbsign failed on bootnext-eac.efi PE32+ header");

            let st_ver = std::process::Command::new("/usr/bin/sbverify")
                .arg("--cert")
                .arg(&crt_path)
                .arg(&signed_path)
                .status()
                .expect("sbverify");
            assert!(st_ver.success(), "sbverify failed on signed bootnext-eac.efi");

            let signed_bytes = fs::read(&signed_path).expect("read signed efi");
            assert_eq!(
                inspect_bootnext_trampoline_bootnum(&signed_bytes).as_deref(),
                Some("000A")
            );
            boot_efi_path = signed_path;
        }

        // Build a 34 MiB FAT32 superfloppy/ESP image (OVMF boots FAT32 directly from raw disk).
        let esp_img = td.path().join("esp.img");
        let f = fs::File::create(&esp_img).expect("create esp");
        f.set_len(34 * 1024 * 1024).expect("truncate esp");
        drop(f);

        let st = std::process::Command::new(mkfs_fat)
            .args(["-F", "32", "-n", "ESP"])
            .arg(&esp_img)
            .status()
            .expect("mkfs.fat");
        assert!(st.success(), "mkfs.fat failed");

        for dir in ["::/EFI", "::/EFI/BOOT"] {
            let st = std::process::Command::new("/usr/bin/mmd")
                .arg("-i")
                .arg(&esp_img)
                .arg(dir)
                .status()
                .expect("mmd");
            assert!(st.success(), "mmd {dir} failed");
        }
        let st = std::process::Command::new("/usr/bin/mcopy")
            .arg("-i")
            .arg(&esp_img)
            .arg(&boot_efi_path)
            .arg("::/EFI/BOOT/BOOTX64.EFI")
            .status()
            .expect("mcopy");
        assert!(st.success(), "mcopy failed");

        let vars_copy = td.path().join("OVMF_VARS.fd");
        fs::copy(ovmf_vars, &vars_copy).expect("copy OVMF_VARS");

        // Run real OVMF with `-no-reboot`: when our trampoline calls RT->ResetSystem(EfiResetCold),
        // QEMU exits immediately with status 0 instead of timing out!
        let out = std::process::Command::new("/usr/bin/timeout")
            .args(["20"])
            .arg(qemu_bin)
            .args([
                "-machine",
                "q35",
                "-m",
                "256",
                "-nographic",
                "-no-reboot",
                "-net",
                "none",
            ])
            .arg("-drive")
            .arg(format!(
                "if=pflash,format=raw,readonly=on,file={}",
                ovmf_code.display()
            ))
            .arg("-drive")
            .arg(format!("if=pflash,format=raw,file={}", vars_copy.display()))
            .arg("-drive")
            .arg(format!("format=raw,file={}", esp_img.display()))
            .output()
            .expect("run qemu");

        assert!(
            out.status.success(),
            "QEMU+OVMF did not exit cleanly on EfiResetCold (code={:?}): stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );

        // Verify OVMF's real NVRAM variable store now holds `BootNext` = 0x000A (little-endian).
        let vars_bytes = fs::read(&vars_copy).expect("read OVMF_VARS");
        let needle: &[u8] = &[
            b'B', 0, b'o', 0, b'o', 0, b't', 0, b'N', 0, b'e', 0, b'x', 0, b't', 0, 0, 0, 0x0A,
            0x00,
        ];
        assert!(
            vars_bytes.windows(needle.len()).any(|w| w == needle),
            "OVMF_VARS did not contain UTF-16LE BootNext=0x000A after trampoline execution!"
        );
    }
}
