//! Central RustGuard Two-Way Distro Isolation & Green-Light Write-Permit Gate
//! (`debian_update_core::shield`).
//!
//! Compile-time and runtime invariants:
//! 1. **Two-Way Hard Isolation:** Non-Debian paths/exceptions are hard-blocked on pure Debian,
//!    and Debian-only paths (`apt modernize-sources`, `apt-listbugs`, Debian `nvidia-driver`,
//!    GRUB/ESP mutations on Pop!_OS `kernelstub`, auto-`full-upgrade` on MX/LMDE/Mint/Ubuntu/Pop!_OS)
//!    are hard-blocked on matching derivatives and Ubuntu/Pop!_OS.
//! 2. **Green Light Before Any Script (`RustGuardPermit<K>`):** `RustGuardPermit<K>` carries a
//!    private `_seal: ()` field and omits `Clone`, `Copy`, `Default`, and `Deserialize`. No crate
//!    outside `debian_update_core::shield` can forge a permit. Combined with `#[must_use]` and
//!    workspace `unused_must_use = "deny"`, dropping an unused permit is a compile error.
//! 3. **CachyOS Master of NVIDIA on Debian 13+ / MX 25 / LMDE 7 / Devuan 6 / Ubuntu 24.04+ / Mint:**
//!    Allowed whenever host `glibc` (`SHT_GNU_VERDEF`), staged ELF `GLIBC_*` requirements, CPU ISA
//!    tier, GPU `>= Maxwell`, and bootloader governance pass; hard-blocked on Bookworm / LMDE 6 /
//!    Ubuntu <= 22.04 Jammy / Pop!_OS `kernelstub` / pre-Maxwell.

use crate::cachyos::{self, KernelTrack};
use crate::distro::{
    BootGovernance, DebianBase, DistroKind, DistroProfile, GlibcVersion, InitKind, RepoGovernance,
};
use crate::gates::{Gate, Group};
use crate::nvidia::{
    self, NvidiaDriverBranch, NvidiaGeneration, PciNvidiaGpu, RustGuardDriverAdvice,
};
use crate::sysroot::SysRoot;
use crate::tweaks::{self, TweakId};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::marker::PhantomData;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

mod private {
    pub trait Sealed {}
}

/// Minimum `glibc` version required by CachyOS userspace companions (`nvidia-settings`,
/// `egl-wayland2`) and kbuild host tools (`modpost`, `objtool`, `resolve_btfids`).
pub const CACHYOS_MIN_HOST_GLIBC: GlibcVersion = GlibcVersion::new(2, 38);

/// Which execution boundary minted a [`RustGuardPermit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitStage {
    /// Unprivileged Core / GUI / CLI planning and cache staging.
    Stage1CorePlan,
    /// Privileged `debian-update-helper` re-verified against live [`SysRoot`].
    Stage2HelperLiveRoot,
}

/// Deterministic RustGuard Safety Shield verdict for UI presentation and pre-write gating.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldVerdict {
    /// Capability is natively permitted on this host profile.
    Allow,
    /// Capability is permitted with a calm neutral note or recipe hint.
    AllowWithNote {
        recipe_hint: Option<&'static str>,
        note: String,
    },
    /// Capability requires explicit user consent matching `warn_code`.
    WarnGate {
        warn_code: &'static str,
        reason: String,
        native_tool_hint: Option<&'static str>,
    },
    /// Capability is omitted in GUI navigation and refused by the helper on this host.
    Hide { reason: String },
    /// Capability is unconditionally refused in both Stage 1 and Stage 2.
    HardBlock {
        block_code: &'static str,
        reason: String,
        recommended_alternative: Option<&'static str>,
    },
}

impl ShieldVerdict {
    /// True when the verdict allows execution without explicit `WarnGate` consent.
    #[must_use]
    pub const fn is_allowed_immediately(&self) -> bool {
        matches!(self, Self::Allow | Self::AllowWithNote { .. })
    }

    /// True when the verdict blocks execution (`Hide` or `HardBlock`).
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::Hide { .. } | Self::HardBlock { .. })
    }
}

/// Structured fail-closed refusal returned whenever RustGuard denies a [`RustGuardPermit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldRefusal {
    /// Capability is `HardBlock` or `Hide` on the detected [`DistroProfile`].
    DistroBlocked {
        permit_id: &'static str,
        distro: DistroKind,
        init: InitKind,
        code: &'static str,
        reason: String,
    },
    /// Capability returned `WarnGate`, and the caller did not supply matching explicit consent.
    WarnConsentRequired {
        permit_id: &'static str,
        warn_code: &'static str,
        reason: String,
    },
    /// Compile-time / drill gate in `gates.rs` is closed.
    MasterGateClosed {
        permit_id: &'static str,
        group: Group,
    },
    /// Hardware, CPU ISA, GPU generation, or ELF `GLIBC_*` ABI check failed.
    AbiOrHardwareIncompatible {
        permit_id: &'static str,
        detail: String,
    },
    /// Target filesystem path lies outside `K::allows_target_path()` (cross-contamination guard).
    PathOutsidePermitScope {
        permit_id: &'static str,
        path: String,
    },
    /// Generated script payload failed mandatory pre-write hygiene verification.
    ScriptPreflightFailed {
        permit_id: &'static str,
        path: String,
        detail: String,
    },
    /// Stage 1 permit passed to a Stage 2 privileged write primitive.
    InsufficientPermitStage {
        permit_id: &'static str,
        expected: PermitStage,
        actual: PermitStage,
    },
    /// Filesystem I/O failed while writing under `PermittedFs`.
    IoError {
        permit_id: &'static str,
        path: String,
        detail: String,
    },
}

impl fmt::Display for ShieldRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DistroBlocked {
                permit_id,
                distro,
                code,
                reason,
                ..
            } => write!(
                f,
                "RustGuard blocked '{permit_id}' on {} [{code}]: {reason}",
                distro.display_name()
            ),
            Self::WarnConsentRequired {
                permit_id,
                warn_code,
                reason,
            } => write!(
                f,
                "RustGuard requires explicit consent '{warn_code}' for '{permit_id}': {reason}"
            ),
            Self::MasterGateClosed { permit_id, group } => write!(
                f,
                "RustGuard master gate '{}' is closed for '{permit_id}'",
                group.name()
            ),
            Self::AbiOrHardwareIncompatible { permit_id, detail } => {
                write!(f, "RustGuard ABI/hardware check blocked '{permit_id}': {detail}")
            }
            Self::PathOutsidePermitScope { permit_id, path } => write!(
                f,
                "RustGuard blocked write outside '{permit_id}' permit scope: {path}"
            ),
            Self::ScriptPreflightFailed {
                permit_id,
                path,
                detail,
            } => write!(
                f,
                "RustGuard script preflight rejected '{path}' for '{permit_id}': {detail}"
            ),
            Self::InsufficientPermitStage {
                permit_id,
                expected,
                actual,
            } => write!(
                f,
                "RustGuard refused '{permit_id}' write: requires {expected:?}, got {actual:?}"
            ),
            Self::IoError {
                permit_id,
                path,
                detail,
            } => write!(f, "RustGuard I/O error writing '{path}' for '{permit_id}': {detail}"),
        }
    }
}

impl std::error::Error for ShieldRefusal {}

/// Compile-time capability class for a specific category of system or user mutation.
pub trait PermitKind: private::Sealed + Copy + fmt::Debug + 'static {
    /// Canonical audit identifier (`shield.permit.<ID>`).
    const ID: &'static str;
    /// Optional `gates::Group` master switch that must also be open.
    const GATE_GROUP: Option<Group>;
    /// Evaluates distro, base, init, and governance isolation rules for this capability.
    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict;
    /// Path-confinement predicate: returns `true` ONLY for logical system paths this capability
    /// is permitted to create, overwrite, or delete on `profile`.
    fn allows_target_path(logical_path: &Path, profile: &DistroProfile) -> bool;
}

/// Unforgeable proof that RustGuard verified [`DistroProfile`], ABI/hardware rules, and
/// [`Gate`], issuing an explicit Green Light for capability `K`.
///
/// Deliberately omits `Clone`, `Copy`, `Default`, and `Deserialize`.
#[must_use = "RustGuardPermit must be passed to PermittedFs, a stager, or a privileged executor"]
pub struct RustGuardPermit<K: PermitKind> {
    profile_digest: String,
    distro_kind: DistroKind,
    init_kind: InitKind,
    stage: PermitStage,
    by_drill: bool,
    _marker: PhantomData<fn() -> K>,
    _seal: (),
}

impl<K: PermitKind> RustGuardPermit<K> {
    /// Host [`DistroKind`] verified when this permit was minted.
    #[must_use]
    pub const fn distro_kind(&self) -> DistroKind {
        self.distro_kind
    }

    /// Host [`InitKind`] verified when this permit was minted.
    #[must_use]
    pub const fn init_kind(&self) -> InitKind {
        self.init_kind
    }

    /// Execution stage that minted this permit.
    #[must_use]
    pub const fn stage(&self) -> PermitStage {
        self.stage
    }

    /// True if a root drill entry opened the underlying [`Gate`].
    #[must_use]
    pub const fn by_drill(&self) -> bool {
        self.by_drill
    }

    /// SHA-256 digest of the [`DistroProfile`] bound into this permit.
    #[must_use]
    pub fn profile_digest(&self) -> &str {
        &self.profile_digest
    }
}

/// Evaluates the [`ShieldVerdict`] for capability `K` on `profile` without minting a permit.
#[must_use]
pub fn evaluate_shield<K: PermitKind>(profile: &DistroProfile) -> ShieldVerdict {
    K::evaluate_distro(profile)
}

/// Evaluates `K` on `profile`, checks the optional master [`Gate`] and `WarnGate` consent,
/// and mints an unforgeable [`RustGuardPermit<K>`] on Green Light.
pub fn issue_permit<K: PermitKind>(
    profile: &DistroProfile,
    stage: PermitStage,
    gate: Option<&Gate>,
    warn_ack: Option<&str>,
) -> Result<RustGuardPermit<K>, ShieldRefusal> {
    let mut by_drill = false;
    if let Some(group) = K::GATE_GROUP {
        if let Some(g) = gate {
            if !g.open {
                return Err(ShieldRefusal::MasterGateClosed {
                    permit_id: K::ID,
                    group,
                });
            }
            by_drill = g.by_drill;
        } else if !group.open_for_good() {
            return Err(ShieldRefusal::MasterGateClosed {
                permit_id: K::ID,
                group,
            });
        }
    }

    match K::evaluate_distro(profile) {
        ShieldVerdict::Allow | ShieldVerdict::AllowWithNote { .. } => {}
        ShieldVerdict::WarnGate {
            warn_code, reason, ..
        } => {
            if warn_ack != Some(warn_code) {
                return Err(ShieldRefusal::WarnConsentRequired {
                    permit_id: K::ID,
                    warn_code,
                    reason,
                });
            }
        }
        ShieldVerdict::Hide { reason } => {
            return Err(ShieldRefusal::DistroBlocked {
                permit_id: K::ID,
                distro: profile.kind,
                init: profile.init,
                code: "hidden-on-distro",
                reason,
            });
        }
        ShieldVerdict::HardBlock {
            block_code, reason, ..
        } => {
            return Err(ShieldRefusal::DistroBlocked {
                permit_id: K::ID,
                distro: profile.kind,
                init: profile.init,
                code: block_code,
                reason,
            });
        }
    }

    Ok(RustGuardPermit {
        profile_digest: profile.profile_digest.clone(),
        distro_kind: profile.kind,
        init_kind: profile.init,
        stage,
        by_drill,
        _marker: PhantomData,
        _seal: (),
    })
}

// ---------------------------------------------------------------------------
// Sealed PermitKind capability markers
// ---------------------------------------------------------------------------

macro_rules! define_permit_marker {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug)]
        pub struct $name;
        impl private::Sealed for $name {}
    };
}

define_permit_marker!(AptPlanExec, "Safe APT upgrade plan execution (`apply-plan`, `install-held-safe`).");
define_permit_marker!(AptPackageMutate, "Targeted APT install/remove/repair/multilib execution.");
define_permit_marker!(AptModernizeSourcesWrite, "Executing `apt modernize-sources --assume-yes` (pure Debian native only).");
define_permit_marker!(AptSourcesDropinWrite, "Writing isolated managed APT `.sources` drop-ins and keyrings.");
define_permit_marker!(AptPinDropinWrite, "Writing managed `/etc/apt/preferences.d/99-norse-cachyos-nvidia` pin.");
define_permit_marker!(CachyosKernelStageAndApply, "Staging and applying CachyOS kernel bundles.");
define_permit_marker!(DebianNvidiaApply, "Installing Debian native `nvidia-driver` packages.");
define_permit_marker!(CachyosNvidiaMasterApply, "Staging and applying CachyOS Master of NVIDIA userspace + DKMS bundles.");
define_permit_marker!(MokSignAndEnroll, "Signing DKMS kernel modules and enrolling local MOK certificates.");
define_permit_marker!(GrubConfigAndHookWrite, "Writing GRUB drop-ins and kernel priority hooks (hard-blocked on Pop!_OS `kernelstub`).");
define_permit_marker!(LimineEspAndHookWrite, "Writing Limine UEFI ESP assets and kernel hooks.");
define_permit_marker!(SdbootEspAndHookWrite, "Writing Norse `systemd-boot` ESP assets and kernel hooks.");
define_permit_marker!(RefindEspAndHookWrite, "Writing `rEFInd` UEFI ESP assets and drop-ins.");
define_permit_marker!(EacSystemdSetupWrite, "Setting up CachyOS EAC Linux v2 on systemd hosts.");
define_permit_marker!(EacNonSystemdAdapterWrite, "Staging the scoped non-systemd EAC socket adapter (blocked on systemd hosts!).");
define_permit_marker!(NonSystemdServiceScriptWrite, "Writing non-systemd init scripts (`/etc/init.d/norse-*`) ONLY on non-systemd hosts.");
define_permit_marker!(SystemTweakDropinWrite, "Writing managed system tweak drop-ins under `/etc/`.");
define_permit_marker!(UserConfigAndTweakWrite, "Writing user-scoped tweak drop-ins, AppImages, and session configs under `$HOME`.");
define_permit_marker!(FstabMountWrite, "Writing managed `/etc/fstab` stanzas and mount points (locks `/recovery`).");
define_permit_marker!(SysadminAndPrinterMutate, "Firewall, group, conffile, probe-config, and CUPS printer mutations.");
define_permit_marker!(CuratedBundleStage, "Staging curated app `.deb` bundles.");

fn norm_path(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn is_forbidden_distro_source_file(p: &str) -> bool {
    matches!(
        p,
        "/etc/apt/sources.list"
            | "/etc/apt/sources.list.d/mx.list"
            | "/etc/apt/sources.list.d/debian.list"
            | "/etc/apt/sources.list.d/official-package-repositories.list"
            | "/etc/apt/sources.list.d/ubuntu.sources"
            | "/etc/apt/sources.list.d/system.sources"
    ) || p.starts_with("/etc/apt/sources.list.d/pop-os-")
}

fn has_protected_esp_vendor_segment(p: &str) -> bool {
    let lower = p.to_ascii_lowercase();
    for forbidden in [
        "/efi/debian/",
        "/efi/ubuntu/",
        "/efi/pop_os",
        "/efi/boot/",
        "/efi/microsoft/",
    ] {
        if lower.contains(forbidden) {
            return true;
        }
    }
    false
}

impl PermitKind for AptPlanExec {
    const ID: &'static str = "apt-plan-exec";
    const GATE_GROUP: Option<Group> = Some(Group::UpdateRun);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.track.is_franken_mixed() {
            return ShieldVerdict::WarnGate {
                warn_code: "franken-mixed-sources",
                reason: "Mixed release archives are active. Full distribution upgrades remain blocked, and safe zero-removal upgrades can proceed if this setup is intentional.".to_owned(),
                native_tool_hint: Some("Inspect Software Sources if mixed release archives were not enabled intentionally."),
            };
        }
        if matches!(profile.kind, DistroKind::UnknownDebianLike) {
            return ShieldVerdict::WarnGate {
                warn_code: "unknown-distro",
                reason: "OS identity could not be verified. Full distribution upgrades remain blocked, and safe zero-removal upgrades can proceed only with explicit consent.".to_owned(),
                native_tool_hint: Some("Verify /etc/os-release or use your distribution's native package manager."),
            };
        }
        ShieldVerdict::Allow
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        matches!(
            norm_path(logical_path).as_str(),
            "/run/debian-update/defer-nvidia-dkms" | "/run/debian-update/helper.lock"
        )
    }
}

impl PermitKind for AptPackageMutate {
    const ID: &'static str = "apt-package-mutate";
    const GATE_GROUP: Option<Group> = Some(Group::UpdateRun);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        AptPlanExec::evaluate_distro(profile)
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        norm_path(logical_path).starts_with("/var/lib/debian-update/helper-stage/")
    }
}

impl PermitKind for AptModernizeSourcesWrite {
    const ID: &'static str = "apt-modernize-sources";
    const GATE_GROUP: Option<Group> = Some(Group::UpdateRun);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.track.is_franken_mixed() {
            return ShieldVerdict::HardBlock {
                block_code: "franken-mixed-sources",
                reason: "Refusing to modernize mixed-suite APT sources.".to_owned(),
                recommended_alternative: None,
            };
        }
        if profile.kind == DistroKind::Debian
            && profile.repo_governance == RepoGovernance::DebianNative
        {
            return ShieldVerdict::Allow;
        }
        let (code, alt) = match profile.kind {
            DistroKind::MxLinux => ("mx-repo-manager-lock", Some("mx-repo-manager")),
            DistroKind::Lmde | DistroKind::LinuxMint => ("mintsources-lock", Some("mintsources")),
            DistroKind::PopOs => ("pop-upgrade-sources-lock", Some("pop-upgrade")),
            k if k.is_ubuntu_official() => ("ubuntu-native-deb822", Some("software-properties-gtk")),
            _ => ("non-debian-sources-governance", None),
        };
        ShieldVerdict::HardBlock {
            block_code: code,
            reason: format!(
                "APT sources modernization is restricted to pure Debian native repositories; {} manages its own repository layout.",
                profile.kind.display_name()
            ),
            recommended_alternative: alt,
        }
    }

    fn allows_target_path(_logical_path: &Path, profile: &DistroProfile) -> bool {
        profile.kind == DistroKind::Debian
            && profile.repo_governance == RepoGovernance::DebianNative
    }
}

impl PermitKind for AptSourcesDropinWrite {
    const ID: &'static str = "apt-sources-dropin";
    const GATE_GROUP: Option<Group> = Some(Group::UpdateRun);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.track.is_franken_mixed() {
            return ShieldVerdict::HardBlock {
                block_code: "franken-mixed-sources",
                reason: "Refusing to add external APT drop-ins while sources mix incompatible suites.".to_owned(),
                recommended_alternative: None,
            };
        }
        match profile.kind {
            DistroKind::Debian => ShieldVerdict::Allow,
            k if k.is_ubuntu_official() => ShieldVerdict::Allow,
            DistroKind::MxLinux => ShieldVerdict::WarnGate {
                warn_code: "extrepo-on-mx",
                reason: "MX Linux manages third-party repositories through MX Package Installer; drop-ins must stay isolated.".to_owned(),
                native_tool_hint: Some("mx-packageinstaller"),
            },
            DistroKind::Lmde | DistroKind::LinuxMint => ShieldVerdict::WarnGate {
                warn_code: "extrepo-on-mint",
                reason: "Mint/LMDE uses mintsources; drop-ins are isolated and never touch official-package-repositories.list.".to_owned(),
                native_tool_hint: Some("mintsources"),
            },
            DistroKind::PopOs => ShieldVerdict::WarnGate {
                warn_code: "extrepo-on-popos",
                reason: "Pop!_OS manages system repositories in system.sources; drop-ins stay strictly isolated.".to_owned(),
                native_tool_hint: Some("repoman"),
            },
            _ => ShieldVerdict::HardBlock {
                block_code: "extrepo-unsupported-distro",
                reason: format!(
                    "External APT drop-in writes are blocked on {}.",
                    profile.kind.display_name()
                ),
                recommended_alternative: None,
            },
        }
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        if is_forbidden_distro_source_file(&p) || p.contains("..") {
            return false;
        }
        (p.starts_with("/etc/apt/sources.list.d/90-debian-update-") && p.ends_with(".sources"))
            || (p.starts_with("/etc/apt/sources.list.d/extrepo_") && p.ends_with(".sources"))
            || (p.starts_with("/etc/apt/sources.list.d/noctalia-") && p.ends_with(".sources"))
            || (p.starts_with("/usr/share/keyrings/") && p.ends_with(".gpg"))
    }
}

impl PermitKind for AptPinDropinWrite {
    const ID: &'static str = "apt-pin-dropin";
    const GATE_GROUP: Option<Group> = Some(Group::NvidiaInstall);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        CachyosNvidiaMasterApply::evaluate_distro(profile)
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        p == "/etc/apt/preferences.d/99-norse-cachyos-nvidia"
            || p == "/etc/apt/preferences.d/95-norse-cachyos-nvidia-master.pref"
    }
}

fn evaluate_cachyos_distro_base(profile: &DistroProfile) -> ShieldVerdict {
    if profile.track.is_franken_mixed() {
        return ShieldVerdict::HardBlock {
            block_code: "franken-mixed-sources",
            reason: "CachyOS kernel/NVIDIA bundles are blocked on mixed-suite APT configurations.".to_owned(),
            recommended_alternative: None,
        };
    }
    if profile.boot_governance == BootGovernance::PopOsKernelstub
        || profile.kind == DistroKind::PopOs
    {
        return ShieldVerdict::HardBlock {
            block_code: "popos-kernelstub-lock",
            reason: "Pop!_OS manages kernels via kernelstub and system76-driver-nvidia; CachyOS bundles are hard-blocked.".to_owned(),
            recommended_alternative: Some("Use Pop!_OS System76 kernels via pop-upgrade."),
        };
    }
    let is_supported_ubuntu = profile.kind.is_ubuntu_official()
        || matches!(profile.kind, DistroKind::LinuxMint | DistroKind::Zorin);
    let is_supported_debian = matches!(
        profile.kind,
        DistroKind::Debian
            | DistroKind::MxLinux
            | DistroKind::Lmde
            | DistroKind::Devuan
            | DistroKind::Sparky
    );
    if !is_supported_debian && !is_supported_ubuntu {
        return ShieldVerdict::HardBlock {
            block_code: "cachyos-unsupported-distro",
            reason: format!(
                "CachyOS kernel bundles are not supported on {}.",
                profile.kind.display_name()
            ),
            recommended_alternative: None,
        };
    }
    if profile.base.is_bookworm() {
        return ShieldVerdict::HardBlock {
            block_code: "bookworm-glibc-too-old",
            reason: "Debian 12 Bookworm / LMDE 6 / Devuan 5 (glibc 2.36) is below the CachyOS GLIBC_2.38 ABI floor.".to_owned(),
            recommended_alternative: Some("Upgrade to Debian 13 (Trixie), MX 25, LMDE 7, or Devuan 6."),
        };
    }
    if profile.base == DebianBase::UbuntuJammy2204 {
        return ShieldVerdict::HardBlock {
            block_code: "ubuntu-jammy-glibc-too-old",
            reason: format!(
                "{} 22.04 Jammy (glibc 2.35) is below the CachyOS GLIBC_2.38 ABI floor.",
                profile.kind.display_name()
            ),
            recommended_alternative: Some("Upgrade to 24.04 LTS (Noble), 26.04 LTS (Resolute), or 26.10."),
        };
    }
    if let Some(host_glibc) = profile.abi.max_glibc_amd64
        && host_glibc < CACHYOS_MIN_HOST_GLIBC
    {
        return ShieldVerdict::HardBlock {
            block_code: "host-glibc-too-old",
            reason: format!(
                "Host libc.so.6 exports up to GLIBC_{host_glibc}, below the required GLIBC_{CACHYOS_MIN_HOST_GLIBC} floor."
            ),
            recommended_alternative: None,
        };
    }

    match profile.base {
        DebianBase::Forky14 | DebianBase::Sid if profile.kind == DistroKind::Debian => {
            ShieldVerdict::Allow
        }
        DebianBase::Trixie13 | DebianBase::Forky14 | DebianBase::Sid if is_supported_debian => {
            if profile.cachyos_nvidia_master_installed {
                ShieldVerdict::AllowWithNote {
                    recipe_hint: Some("cachyos-nvidia-master-trixie"),
                    note: format!(
                        "CachyOS Master of NVIDIA is verified compatible with {} (Trixie ABI).",
                        profile.kind.display_name()
                    ),
                }
            } else {
                ShieldVerdict::WarnGate {
                    warn_code: "cachyos-on-trixie-base",
                    reason: format!(
                        "CachyOS kernels are supported on {} (Trixie base) after ELF glibc, CPU ISA, and GPU checks pass.",
                        profile.kind.display_name()
                    ),
                    native_tool_hint: if profile.kind == DistroKind::MxLinux {
                        Some("MX AHS Liquorix kernels are also available via mx-packageinstaller.")
                    } else {
                        Some("trixie-backports kernels are also available.")
                    },
                }
            }
        }
        DebianBase::UbuntuNoble2404
        | DebianBase::UbuntuInterim25xx
        | DebianBase::UbuntuResolute2604
        | DebianBase::UbuntuStonking2610
            if is_supported_ubuntu =>
        {
            if profile.cachyos_nvidia_master_installed || !profile.nvidia_gpu_present {
                ShieldVerdict::AllowWithNote {
                    recipe_hint: Some("cachyos-on-ubuntu-family"),
                    note: format!(
                        "CachyOS kernels are verified compatible with {} ({}) via CachyOS NVIDIA Master + ELF glibc checks.",
                        profile.kind.display_name(),
                        profile.base.slug()
                    ),
                }
            } else {
                ShieldVerdict::WarnGate {
                    warn_code: "cachyos-on-ubuntu-family",
                    reason: format!(
                        "CachyOS kernels on {} ({}) enforce CachyOS NVIDIA Master (replacing Ubuntu nvidia-driver-*) and leave Canonical EFI/ubuntu/shimx64.efi untouched.",
                        profile.kind.display_name(),
                        profile.base.slug()
                    ),
                    native_tool_hint: Some("ubuntu-drivers"),
                }
            }
        }
        _ => ShieldVerdict::HardBlock {
            block_code: "unknown-base-generation",
            reason: "Unable to verify a Debian 13 (Trixie)+ or Ubuntu 24.04 (Noble)+ base release for CachyOS bundles.".to_owned(),
            recommended_alternative: None,
        },
    }
}

impl PermitKind for CachyosKernelStageAndApply {
    const ID: &'static str = "cachyos-kernel-stage-and-apply";
    const GATE_GROUP: Option<Group> = Some(Group::KernelInstall);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        evaluate_cachyos_distro_base(profile)
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        !p.contains("..")
            && (p == "/etc/initramfs-tools/conf.d/95-norse-cachyos-hostonly.conf"
                || p == "/etc/dracut.conf.d/95-norse-cachyos-hostonly.conf"
                || p.starts_with("/var/lib/debian-update/helper-stage/"))
    }
}

impl PermitKind for CachyosNvidiaMasterApply {
    const ID: &'static str = "cachyos-nvidia-master-apply";
    const GATE_GROUP: Option<Group> = Some(Group::NvidiaInstall);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        evaluate_cachyos_distro_base(profile)
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        !p.contains("..")
            && (p == "/etc/depmod.d/95-norse-nvidia-dkms-first.conf"
                || p == "/etc/depmod.d/95-norse-nvidia-priority.conf"
                || p == "/etc/apt/preferences.d/99-norse-cachyos-nvidia"
                || p == "/etc/apt/preferences.d/95-norse-cachyos-nvidia-master.pref"
                || p.starts_with("/var/lib/debian-update/helper-stage/"))
    }
}

impl PermitKind for DebianNvidiaApply {
    const ID: &'static str = "debian-nvidia-apply";
    const GATE_GROUP: Option<Group> = Some(Group::NvidiaInstall);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.track.is_franken_mixed() {
            return ShieldVerdict::HardBlock {
                block_code: "franken-mixed-sources",
                reason: "Refusing Debian NVIDIA driver install on mixed-suite APT sources.".to_owned(),
                recommended_alternative: None,
            };
        }
        match profile.kind {
            DistroKind::Debian | DistroKind::Sparky | DistroKind::Kali => ShieldVerdict::Allow,
            DistroKind::Lmde => ShieldVerdict::AllowWithNote {
                recipe_hint: None,
                note: "LMDE uses Debian stock NVIDIA driver packages.".to_owned(),
            },
            DistroKind::MxLinux => ShieldVerdict::WarnGate {
                warn_code: "debian-nvidia-on-mx",
                reason: "MX Linux provides ddm-mx for NVIDIA drivers; proceed only if you intend to use Debian native packages.".to_owned(),
                native_tool_hint: Some("ddm-mx"),
            },
            DistroKind::Devuan => ShieldVerdict::WarnGate {
                warn_code: "debian-nvidia-on-devuan",
                reason: "Devuan uses non-systemd service supervision for NVIDIA helpers.".to_owned(),
                native_tool_hint: None,
            },
            DistroKind::PopOs => ShieldVerdict::HardBlock {
                block_code: "popos-nvidia-lock",
                reason: "Pop!_OS manages NVIDIA drivers via system76-driver-nvidia; Debian nvidia-driver packages are blocked.".to_owned(),
                recommended_alternative: Some("system76-driver-nvidia"),
            },
            k if k.is_ubuntu_family() => ShieldVerdict::HardBlock {
                block_code: "ubuntu-nvidia-lock",
                reason: format!(
                    "{} uses versioned Ubuntu nvidia-driver-* packages via ubuntu-drivers; Debian nvidia-driver installation is blocked.",
                    k.display_name()
                ),
                recommended_alternative: Some("ubuntu-drivers"),
            },
            _ => ShieldVerdict::HardBlock {
                block_code: "nvidia-unsupported-distro",
                reason: format!(
                    "Debian NVIDIA driver writes are blocked on {}.",
                    profile.kind.display_name()
                ),
                recommended_alternative: None,
            },
        }
    }

    fn allows_target_path(_logical_path: &Path, _profile: &DistroProfile) -> bool {
        false
    }
}

impl PermitKind for MokSignAndEnroll {
    const ID: &'static str = "mok-sign-and-enroll";
    const GATE_GROUP: Option<Group> = Some(Group::MokSign);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.track.is_franken_mixed() || matches!(profile.kind, DistroKind::UnknownDebianLike)
        {
            return ShieldVerdict::HardBlock {
                block_code: "mok-unsupported-distro",
                reason: "Refusing MOK signing/enrollment on unrecognized or mixed-suite host.".to_owned(),
                recommended_alternative: None,
            };
        }
        ShieldVerdict::Allow
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        if p.contains("..") || p.contains("cachyos-eac") {
            return false;
        }
        p.starts_with("/usr/lib/modules/")
            || p.starts_with("/lib/modules/")
            || p.starts_with("/boot/vmlinuz-")
            || p == "/var/lib/dkms/mok.pem"
            || p == "/var/lib/shim-signed/mok/MOK.pem"
    }
}

impl PermitKind for GrubConfigAndHookWrite {
    const ID: &'static str = "grub-config-and-hook-write";
    const GATE_GROUP: Option<Group> = Some(Group::GrubWrite);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.boot_governance == BootGovernance::PopOsKernelstub
            || profile.kind == DistroKind::PopOs
        {
            return ShieldVerdict::HardBlock {
                block_code: "popos-kernelstub-lock",
                reason: "Pop!_OS boots via systemd-boot and kernelstub; writing GRUB configs or kernel GRUB hooks is hard-blocked.".to_owned(),
                recommended_alternative: Some("kernelstub"),
            };
        }
        if profile.track.is_franken_mixed() || matches!(profile.kind, DistroKind::UnknownDebianLike)
        {
            return ShieldVerdict::HardBlock {
                block_code: "grub-unsupported-distro",
                reason: "Refusing GRUB writes on unrecognized or mixed-suite host.".to_owned(),
                recommended_alternative: None,
            };
        }
        match profile.kind {
            DistroKind::Debian | DistroKind::Lmde | DistroKind::Sparky | DistroKind::Kali => {
                ShieldVerdict::Allow
            }
            DistroKind::MxLinux => ShieldVerdict::WarnGate {
                warn_code: "grub-on-mx",
                reason: "MX Linux provides mx-boot-options for GRUB management; verify before writing GRUB drop-ins.".to_owned(),
                native_tool_hint: Some("mx-boot-options"),
            },
            DistroKind::Devuan | DistroKind::AntiX => ShieldVerdict::WarnGate {
                warn_code: "grub-on-derivative",
                reason: "Verify GRUB configuration on this Debian derivative before applying drop-ins.".to_owned(),
                native_tool_hint: None,
            },
            k if k.is_ubuntu_family() => ShieldVerdict::WarnGate {
                warn_code: "grub-on-ubuntu",
                reason: format!(
                    "{} uses Canonical GRUB shim configuration; confirm before writing drop-ins.",
                    k.display_name()
                ),
                native_tool_hint: None,
            },
            _ => ShieldVerdict::HardBlock {
                block_code: "grub-unsupported-distro",
                reason: "GRUB writes are blocked on this distribution.".to_owned(),
                recommended_alternative: None,
            },
        }
    }

    fn allows_target_path(logical_path: &Path, profile: &DistroProfile) -> bool {
        if profile.boot_governance == BootGovernance::PopOsKernelstub
            || profile.kind == DistroKind::PopOs
        {
            return false;
        }
        let p = norm_path(logical_path);
        !p.contains("..")
            && (p == "/etc/default/grub.d/90-debian-update.cfg"
                || (p.starts_with("/etc/default/grub.d/95-norse-") && p.ends_with(".cfg"))
                || p == "/etc/grub.d/42_norse_lifeline"
                || p == "/etc/kernel/postinst.d/95-norse-grub-priority"
                || p == "/etc/kernel/postrm.d/95-norse-grub-priority")
    }
}

fn evaluate_alt_uefi_bootloader_distro(profile: &DistroProfile, name: &str) -> ShieldVerdict {
    if profile.boot_governance == BootGovernance::PopOsKernelstub
        || profile.kind == DistroKind::PopOs
    {
        return ShieldVerdict::HardBlock {
            block_code: "popos-kernelstub-lock",
            reason: format!(
                "Pop!_OS owns the ESP via kernelstub and /recovery; deploying {name} is hard-blocked."
            ),
            recommended_alternative: Some("Keep Pop!_OS native systemd-boot + kernelstub."),
        };
    }
    if profile.kind.is_ubuntu_family() {
        return ShieldVerdict::HardBlock {
            block_code: "ubuntu-bootloader-lock",
            reason: format!(
                "Side-by-side {name} deployment on {} alongside Canonical EFI/ubuntu shim is currently deferred and locked.",
                profile.kind.display_name()
            ),
            recommended_alternative: None,
        };
    }
    if profile.track.is_franken_mixed()
        || profile.base.is_bookworm()
        || !profile.init.is_systemd()
    {
        return ShieldVerdict::HardBlock {
            block_code: "bootloader-prereq-blocked",
            reason: format!(
                "{name} deployment requires a Debian 13+ (Trixie/Forky/Sid) systemd host."
            ),
            recommended_alternative: None,
        };
    }
    match profile.kind {
        DistroKind::Debian if matches!(profile.base, DebianBase::Forky14 | DebianBase::Sid) => {
            ShieldVerdict::Allow
        }
        DistroKind::Debian | DistroKind::Lmde => ShieldVerdict::WarnGate {
            warn_code: "alt-bootloader-on-trixie",
            reason: format!(
                "{name} deploys into an isolated ESP namespace alongside GRUB on {}.",
                profile.kind.display_name()
            ),
            native_tool_hint: None,
        },
        DistroKind::MxLinux => ShieldVerdict::WarnGate {
            warn_code: "alt-bootloader-on-mx",
            reason: format!(
                "{name} can conflict with mx-boot-repair on MX Linux; confirm before deploying."
            ),
            native_tool_hint: Some("mx-boot-repair"),
        },
        _ => ShieldVerdict::HardBlock {
            block_code: "bootloader-unsupported-distro",
            reason: format!(
                "{name} deployment is blocked on {}.",
                profile.kind.display_name()
            ),
            recommended_alternative: None,
        },
    }
}

impl PermitKind for LimineEspAndHookWrite {
    const ID: &'static str = "limine-esp-and-hook-write";
    const GATE_GROUP: Option<Group> = Some(Group::LimineWrite);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        evaluate_alt_uefi_bootloader_distro(profile, "Limine")
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        if p.contains("..") || has_protected_esp_vendor_segment(&p) {
            return false;
        }
        p.contains("/EFI/limine/")
            || p == "/etc/default/norse-limine"
            || p == "/etc/kernel/postinst.d/zzz-norse-limine"
            || p == "/etc/kernel/postrm.d/zzz-norse-limine"
            || p == "/etc/initramfs/post-update.d/95-norse-limine"
            || p.starts_with("/var/lib/debian-update/limine/")
            || p.starts_with("/var/lib/debian-update/secureboot/")
            || p == "/var/lib/sbctl/keys/custom/db/cachyos-eac-ca.der"
    }
}

impl PermitKind for SdbootEspAndHookWrite {
    const ID: &'static str = "sdboot-esp-and-hook-write";
    const GATE_GROUP: Option<Group> = Some(Group::SdbootWrite);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if !profile.init.is_systemd()
            && !profile.kind.is_ubuntu_family()
            && profile.kind != DistroKind::UnknownDebianLike
        {
            return ShieldVerdict::Hide {
                reason: "systemd-boot deployment is hidden on non-systemd hosts.".to_owned(),
            };
        }
        evaluate_alt_uefi_bootloader_distro(profile, "systemd-boot")
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        if p.contains("..") || has_protected_esp_vendor_segment(&p) {
            return false;
        }
        p.contains("/EFI/norse-sdboot/")
            || p.ends_with("/loader/loader.conf")
            || p.contains("/loader/entries/norse-")
            || p == "/etc/default/norse-sdboot"
            || p == "/etc/kernel/cmdline"
            || p == "/etc/kernel/install.conf"
            || p == "/etc/kernel/postinst.d/zzz-norse-sdboot"
            || p == "/etc/kernel/postrm.d/zzz-norse-sdboot"
            || p == "/etc/initramfs/post-update.d/zzz-norse-sdboot"
            || p.starts_with("/var/lib/debian-update/sdboot/")
    }
}

impl PermitKind for RefindEspAndHookWrite {
    const ID: &'static str = "refind-esp-and-hook-write";
    const GATE_GROUP: Option<Group> = Some(Group::RefindWrite);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        evaluate_alt_uefi_bootloader_distro(profile, "rEFInd")
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        if p.contains("..") || has_protected_esp_vendor_segment(&p) {
            return false;
        }
        p.contains("/EFI/refind/")
            || p == "/etc/default/norse-refind"
            || p.starts_with("/var/lib/debian-update/refind/")
    }
}

impl PermitKind for EacSystemdSetupWrite {
    const ID: &'static str = "eac-systemd-setup-write";
    const GATE_GROUP: Option<Group> = Some(Group::EacSetup);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.boot_governance == BootGovernance::PopOsKernelstub
            || profile.kind == DistroKind::PopOs
        {
            return ShieldVerdict::HardBlock {
                block_code: "popos-eac-lock",
                reason: "EAC Linux v2 ESP/kernelstub setup is hard-blocked on Pop!_OS.".to_owned(),
                recommended_alternative: None,
            };
        }
        if profile.track.is_franken_mixed() || profile.base.is_bookworm() {
            return ShieldVerdict::HardBlock {
                block_code: "eac-base-incompatible",
                reason: "EAC Linux v2 requires a clean Debian 13 (Trixie)+ or Ubuntu 24.04 (Noble)+ base.".to_owned(),
                recommended_alternative: None,
            };
        }
        if profile.base == DebianBase::UbuntuJammy2204 {
            return ShieldVerdict::HardBlock {
                block_code: "ubuntu-jammy-glibc-too-old",
                reason: format!(
                    "{} 22.04 Jammy (glibc 2.35) is below the CachyOS EAC GLIBC_2.38 ABI floor.",
                    profile.kind.display_name()
                ),
                recommended_alternative: Some("Upgrade to 24.04 LTS (Noble), 26.04 LTS (Resolute), or 26.10."),
            };
        }
        if let Some(host_glibc) = profile.abi.max_glibc_amd64
            && host_glibc < CACHYOS_MIN_HOST_GLIBC
        {
            return ShieldVerdict::HardBlock {
                block_code: "host-glibc-too-old",
                reason: format!(
                    "Host libc.so.6 exports up to GLIBC_{host_glibc}, below the required GLIBC_{CACHYOS_MIN_HOST_GLIBC} floor."
                ),
                recommended_alternative: None,
            };
        }
        if !profile.init.is_systemd()
            && matches!(
                profile.kind,
                DistroKind::Debian | DistroKind::MxLinux | DistroKind::Devuan
            )
            && profile.base.is_trixie_or_newer_debian()
        {
            return ShieldVerdict::Hide {
                reason: "Non-systemd host uses EacNonSystemdAdapterWrite instead of systemd EAC setup.".to_owned(),
            };
        }
        match profile.kind {
            DistroKind::Debian if matches!(profile.base, DebianBase::Forky14 | DebianBase::Sid) => {
                ShieldVerdict::Allow
            }
            DistroKind::Debian | DistroKind::MxLinux | DistroKind::Lmde
                if profile.base.is_trixie_or_newer_debian() =>
            {
                ShieldVerdict::WarnGate {
                    warn_code: "eac-on-trixie-base",
                    reason: format!(
                        "EAC Linux v2 on {} requires the CachyOS EAC kernel (and CachyOS NVIDIA Master on NVIDIA GPUs).",
                        profile.kind.display_name()
                    ),
                    native_tool_hint: None,
                }
            }
            k if (k.is_ubuntu_official() || matches!(k, DistroKind::LinuxMint | DistroKind::Zorin))
                && profile.init.is_systemd()
                && profile.base.is_ubuntu_base() =>
            {
                ShieldVerdict::WarnGate {
                    warn_code: "eac-on-ubuntu-family",
                    reason: format!(
                        "EAC Linux v2 on {} ({}) stages an isolated /EFI/cachyos-eac/ BootNext entry alongside untouched EFI/ubuntu/shimx64.efi and enforces CachyOS NVIDIA Master on NVIDIA GPUs.",
                        k.display_name(),
                        profile.base.slug()
                    ),
                    native_tool_hint: None,
                }
            }
            _ => ShieldVerdict::HardBlock {
                block_code: "eac-unsupported-distro",
                reason: format!(
                    "EAC Linux v2 setup is blocked on {}.",
                    profile.kind.display_name()
                ),
                recommended_alternative: None,
            },
        }
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        if p.contains("..") || has_protected_esp_vendor_segment(&p) {
            return false;
        }
        p.contains("/EFI/cachyos-eac/")
            || p.contains("/linux-cachyos-eac/")
            || p.ends_with("/loader/entries/cachyos-eac.conf")
            || p.contains("/EFI/norse-eac/")
            || p == "/etc/initramfs/post-update.d/95-norse-cachyos-eac-esp"
            || p == "/etc/default/grub.d/96-norse-eac-grub-order.cfg"
            || p == "/etc/grub.d/42_norse_eac_bootnext"
            || p.starts_with("/var/lib/debian-update/efivars-backup/")
    }
}

impl PermitKind for EacNonSystemdAdapterWrite {
    const ID: &'static str = "eac-nonsystemd-adapter-write";
    const GATE_GROUP: Option<Group> = Some(Group::EacSetup);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.init.is_systemd() {
            return ShieldVerdict::HardBlock {
                block_code: "systemd-active-forbids-adapter",
                reason: "Non-systemd EAC socket adapter is hard-blocked when systemd is active PID 1.".to_owned(),
                recommended_alternative: Some("Use native systemd EAC Linux v2 setup."),
            };
        }
        if profile.kind.is_ubuntu_family()
            || profile.boot_governance == BootGovernance::PopOsKernelstub
            || profile.track.is_franken_mixed()
            || !profile.base.is_trixie_or_newer_debian()
        {
            return ShieldVerdict::HardBlock {
                block_code: "eac-adapter-unsupported-distro",
                reason: format!(
                    "Non-systemd EAC socket adapter is blocked on {} ({}).",
                    profile.kind.display_name(),
                    profile.base.slug()
                ),
                recommended_alternative: None,
            };
        }
        if matches!(
            profile.kind,
            DistroKind::MxLinux | DistroKind::Devuan | DistroKind::Debian
        ) {
            ShieldVerdict::WarnGate {
                warn_code: "eac-nonsystemd-beta",
                reason: "Stages scoped /usr/libexec/norse-eac socket activator and dual-init-safe /etc/init.d/norse-eac-service without altering global PATH.".to_owned(),
                native_tool_hint: None,
            }
        } else {
            ShieldVerdict::HardBlock {
                block_code: "eac-adapter-unsupported-distro",
                reason: format!(
                    "Non-systemd EAC socket adapter is not supported on {}.",
                    profile.kind.display_name()
                ),
                recommended_alternative: None,
            }
        }
    }

    fn allows_target_path(logical_path: &Path, profile: &DistroProfile) -> bool {
        if profile.init.is_systemd() {
            return false;
        }
        let p = norm_path(logical_path);
        if p.contains("..")
            || p.starts_with("/run/systemd")
            || p == "/usr/bin/systemctl"
            || p == "/usr/local/bin/systemctl"
            || p == "/usr/lib/x86_64-linux-gnu/libsystemd.so.0"
        {
            return false;
        }
        p.starts_with("/usr/libexec/norse-eac/")
            || p == "/etc/init.d/norse-eac-service"
            || p == "/etc/default/norse-eac"
    }
}

impl PermitKind for NonSystemdServiceScriptWrite {
    const ID: &'static str = "nonsystemd-service-script-write";
    const GATE_GROUP: Option<Group> = Some(Group::UpdateRun);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.init.is_systemd() {
            return ShieldVerdict::HardBlock {
                block_code: "systemd-active-forbids-sysv-adapter",
                reason: "Non-systemd service scripts are blocked on systemd hosts.".to_owned(),
                recommended_alternative: None,
            };
        }
        if matches!(
            profile.kind,
            DistroKind::MxLinux | DistroKind::Devuan | DistroKind::AntiX | DistroKind::Debian
        ) && !profile.track.is_franken_mixed()
        {
            ShieldVerdict::Allow
        } else {
            ShieldVerdict::HardBlock {
                block_code: "nonsystemd-service-unsupported-distro",
                reason: format!(
                    "Non-systemd service scripts are blocked on {}.",
                    profile.kind.display_name()
                ),
                recommended_alternative: None,
            }
        }
    }

    fn allows_target_path(logical_path: &Path, profile: &DistroProfile) -> bool {
        if profile.init.is_systemd() {
            return false;
        }
        let p = norm_path(logical_path);
        !p.contains("..")
            && (matches!(
                p.as_str(),
                "/etc/init.d/norse-lactd"
                    | "/etc/init.d/norse-ananicy-cpp"
                    | "/etc/init.d/norse-scx"
                    | "/etc/default/norse-lactd"
                    | "/etc/default/norse-ananicy-cpp"
                    | "/etc/default/norse-scx"
            ) || (p.starts_with("/usr/share/dbus-1/system.d/norse-") && p.ends_with(".conf")))
    }
}

impl PermitKind for SystemTweakDropinWrite {
    const ID: &'static str = "system-tweak-dropin-write";
    const GATE_GROUP: Option<Group> = Some(Group::UpdateRun);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        AptPlanExec::evaluate_distro(profile)
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        TweakId::ALL
            .iter()
            .filter(|id| tweaks::spec(**id).scope == tweaks::TweakScope::System)
            .any(|id| tweaks::spec(*id).target_path == p)
    }
}

impl PermitKind for UserConfigAndTweakWrite {
    const ID: &'static str = "user-config-and-tweak-write";
    const GATE_GROUP: Option<Group> = None;

    fn evaluate_distro(_profile: &DistroProfile) -> ShieldVerdict {
        ShieldVerdict::Allow
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        !p.contains("..")
            && (p.contains("/.config/environment.d/")
                || p.contains("/.config/pipewire/")
                || p.contains("/.config/hypr/")
                || p.contains("/.config/noctalia/")
                || p.contains("/Applications/")
                || p.contains("/.local/share/applications/")
                || p.contains("/.local/share/icons/"))
    }
}

impl PermitKind for FstabMountWrite {
    const ID: &'static str = "fstab-mount-write";
    const GATE_GROUP: Option<Group> = Some(Group::DiskMount);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        if profile.track.is_franken_mixed() || matches!(profile.kind, DistroKind::UnknownDebianLike)
        {
            return ShieldVerdict::HardBlock {
                block_code: "fstab-unsupported-distro",
                reason: "Refusing /etc/fstab writes on unrecognized or mixed-suite host.".to_owned(),
                recommended_alternative: None,
            };
        }
        ShieldVerdict::Allow
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        if p.contains("..") || p == "/recovery" || p.starts_with("/recovery/") {
            return false;
        }
        p == "/etc/fstab"
            || p == "/etc/fstab.bak-debian-update"
            || p.starts_with("/etc/.fstab.debian-update-staged-")
            || p.starts_with("/mnt/")
            || p.starts_with("/media/")
    }
}

impl PermitKind for SysadminAndPrinterMutate {
    const ID: &'static str = "sysadmin-and-printer-mutate";
    const GATE_GROUP: Option<Group> = Some(Group::UpdateRun);

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        AptPlanExec::evaluate_distro(profile)
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        !p.contains("..")
            && (p == "/etc/debian-update/readonly-probes.json"
                || p == "/etc/polkit-1/rules.d/45-debian-update-probes.rules"
                || (p.starts_with("/etc/")
                    && (p.contains(".dpkg-") || p.contains(".ucf-"))))
    }
}

impl PermitKind for CuratedBundleStage {
    const ID: &'static str = "curated-bundle-stage";
    const GATE_GROUP: Option<Group> = None;

    fn evaluate_distro(profile: &DistroProfile) -> ShieldVerdict {
        AptPlanExec::evaluate_distro(profile)
    }

    fn allows_target_path(logical_path: &Path, _profile: &DistroProfile) -> bool {
        let p = norm_path(logical_path);
        !p.contains("..")
            && (p.contains("/debian-update/staging/")
                || p.starts_with("/var/lib/debian-update/helper-stage/"))
    }
}

// ---------------------------------------------------------------------------
// Policy helpers (Two-Way Isolation checks)
// ---------------------------------------------------------------------------

/// Returns `true` when `apt-listbugs` (`bugs.debian.org`) is appropriate for `profile`.
/// Hard-disabled on Ubuntu, official Ubuntu flavors, Pop!_OS, Linux Mint Ubuntu, Zorin, Devuan,
/// and unknown distributions.
#[must_use]
pub fn allows_apt_listbugs(profile: &DistroProfile) -> bool {
    matches!(
        profile.kind,
        DistroKind::Debian
            | DistroKind::MxLinux
            | DistroKind::Lmde
            | DistroKind::Sparky
            | DistroKind::Kali
    ) && !profile.track.is_franken_mixed()
}

/// Evaluates whether automatic `apt-get full-upgrade` (`evaluate_safe_full_upgrade`) is permitted
/// on `profile`. Hard-blocked on MX Linux, LMDE, Linux Mint, Devuan, Ubuntu, Pop!_OS, and
/// FrankenMixed configurations so distro pins and release upgraders are never overridden.
#[must_use]
pub fn allows_auto_full_upgrade(profile: &DistroProfile) -> ShieldVerdict {
    if profile.track.is_franken_mixed() {
        return ShieldVerdict::HardBlock {
            block_code: "franken-mixed-full-upgrade",
            reason: "Auto full-upgrade is blocked when APT sources mix incompatible suites.".to_owned(),
            recommended_alternative: None,
        };
    }
    match profile.kind {
        DistroKind::Debian => match profile.base {
            DebianBase::Forky14 | DebianBase::Sid => ShieldVerdict::Allow,
            DebianBase::Trixie13 => ShieldVerdict::AllowWithNote {
                recipe_hint: None,
                note: "Debian 13 Stable rarely requires full-upgrade; standard upgrade is preferred.".to_owned(),
            },
            _ => ShieldVerdict::HardBlock {
                block_code: "debian-unknown-base-full-upgrade",
                reason: "Auto full-upgrade requires a verified Debian 13+ base.".to_owned(),
                recommended_alternative: None,
            },
        },
        DistroKind::MxLinux => ShieldVerdict::HardBlock {
            block_code: "mx-full-upgrade-blocked",
            reason: "Auto full-upgrade is blocked on MX Linux to protect mx-repo-manager pins and AHS packages.".to_owned(),
            recommended_alternative: Some("Use standard safe upgrade or MX Updater."),
        },
        DistroKind::Lmde | DistroKind::LinuxMint => ShieldVerdict::HardBlock {
            block_code: "mint-full-upgrade-blocked",
            reason: "Auto full-upgrade is blocked on Mint/LMDE to protect mintsources .pref pins.".to_owned(),
            recommended_alternative: Some("Use standard safe upgrade or mintupdate."),
        },
        DistroKind::PopOs => ShieldVerdict::HardBlock {
            block_code: "popos-full-upgrade-blocked",
            reason: "Auto full-upgrade is blocked on Pop!_OS; release transitions are owned by pop-upgrade.".to_owned(),
            recommended_alternative: Some("pop-upgrade"),
        },
        k if k.is_ubuntu_family() => ShieldVerdict::HardBlock {
            block_code: "ubuntu-full-upgrade-blocked",
            reason: format!(
                "Auto full-upgrade is blocked on {}; release upgrades are owned by do-release-upgrade.",
                k.display_name()
            ),
            recommended_alternative: Some("do-release-upgrade"),
        },
        _ => ShieldVerdict::HardBlock {
            block_code: "derivative-full-upgrade-blocked",
            reason: format!(
                "Auto full-upgrade is blocked on {} to preserve distribution pinning.",
                profile.kind.display_name()
            ),
            recommended_alternative: None,
        },
    }
}

/// Evaluates whether a specific [`TweakId`] is supported on `profile` (`InitKind`-aware).
#[must_use]
pub fn allows_tweak(profile: &DistroProfile, tweak: TweakId) -> ShieldVerdict {
    if !profile.init.is_systemd()
        && matches!(
            tweak,
            TweakId::TransparentHugepages | TweakId::ShaderDiskCache | TweakId::FastBootShutdown
        )
    {
        return ShieldVerdict::Hide {
            reason: format!(
                "Tweak '{}' relies on systemd ({}) and is hidden on {} init.",
                tweaks::spec(tweak).key,
                tweaks::spec(tweak).target_path,
                profile.init.slug()
            ),
        };
    }
    SystemTweakDropinWrite::evaluate_distro(profile)
}

/// Evaluates whether a curated application (`id` from [`crate::curated::CATALOG`]) is permitted on `profile`.
#[must_use]
pub fn allows_curated_app(profile: &DistroProfile, app_id: &str) -> ShieldVerdict {
    if matches!(profile.kind, DistroKind::UnknownDebianLike) {
        return ShieldVerdict::HardBlock {
            block_code: "unknown-distro",
            reason: "Unrecognized OS identity; curated app mutations are blocked.".to_owned(),
            recommended_alternative: None,
        };
    }
    if profile.track.is_franken_mixed() {
        return ShieldVerdict::HardBlock {
            block_code: "franken-mixed-sources",
            reason: "Curated app installation is blocked while APT sources mix incompatible suites."
                .to_owned(),
            recommended_alternative: Some("Resolve mixed APT suites in Software Sources first."),
        };
    }
    match app_id {
        "ananicy-cpp" | "scx" if profile.system76_scheduler_present => ShieldVerdict::HardBlock {
            block_code: "system76-scheduler-conflict",
            reason: format!(
                "{} runs system76-scheduler; installing {app_id} causes competing process scheduler policies.",
                profile.kind.display_name()
            ),
            recommended_alternative: Some("Keep system76-scheduler on Pop!_OS."),
        },
        "hyprland" | "hyprland-barebones" | "noctalia" => {
            if profile.kind == DistroKind::PopOs {
                ShieldVerdict::HardBlock {
                    block_code: "popos-cosmic-hyprland-blocked",
                    reason: "Pop!_OS owns its session compositor via COSMIC; Hyprland + Noctalia v5 is blocked.".to_owned(),
                    recommended_alternative: Some("Use Pop!_OS COSMIC desktop."),
                }
            } else if profile.base.is_bookworm() {
                ShieldVerdict::HardBlock {
                    block_code: "bookworm-hyprland-unsupported",
                    reason: "Debian 12 Bookworm / pre-t64 bases cannot build or run Hyprland + Noctalia v5 cleanly (compile yourself or upgrade).".to_owned(),
                    recommended_alternative: Some("Upgrade to Debian 13 (Trixie), LMDE 7, MX 25, or Devuan 6."),
                }
            } else if matches!(
                profile.base,
                DebianBase::UbuntuJammy2204 | DebianBase::UbuntuInterim25xx
            ) {
                ShieldVerdict::HardBlock {
                    block_code: "ubuntu-base-hyprland-unsupported",
                    reason: format!(
                        "{} ({}) is below the Ubuntu 24.04 (Noble)+ baseline for Hyprland + Noctalia v5.",
                        profile.kind.display_name(),
                        profile.base.slug()
                    ),
                    recommended_alternative: Some("Upgrade to Ubuntu 24.04 LTS+, 26.04 LTS, or 26.10."),
                }
            } else if profile.base == DebianBase::UbuntuNoble2404 {
                ShieldVerdict::WarnGate {
                    warn_code: "noble-isolated-opt-bundle",
                    reason: format!(
                        "{} (24.04 Noble) delivers Hyprland + Noctalia v5 via isolated /opt/norse-apps/hyprland-noctalia/ bundle without modifying system libraries.",
                        profile.kind.display_name()
                    ),
                    native_tool_hint: None,
                }
            } else {
                ShieldVerdict::Allow
            }
        }
        _ => ShieldVerdict::Allow,
    }
}

// ---------------------------------------------------------------------------
// CachyOS Kernel + Master of NVIDIA 6-Step Gate (`can_stage_cachyos_kernel`)
// ---------------------------------------------------------------------------

/// Summary of one extracted ELF binary audited before `.deb` assembly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfBinaryAudit {
    /// Logical name or relative path of the staged ELF (e.g. `usr/bin/nvidia-settings`).
    pub name: String,
    /// Highest `GLIBC_<major>.<minor>` symbol version required by this binary (`SHT_GNU_VERNEED`).
    pub max_required_glibc: Option<GlibcVersion>,
    /// True when this binary is a mandatory runtime component (vs optional utility).
    pub mandatory: bool,
}

impl ElfBinaryAudit {
    /// Inspects raw ELF64 bytes via [`cachyos::parse_elf64_abi_requirements`] and records its
    /// maximum required `GLIBC_*` symbol version.
    pub fn from_elf64_bytes(
        name: impl Into<String>,
        bytes: &[u8],
        mandatory: bool,
    ) -> Result<Self, String> {
        let reqs = cachyos::parse_elf64_abi_requirements(bytes)?;
        let max_required_glibc = reqs
            .version_needs
            .iter()
            .filter_map(|tag| GlibcVersion::parse_tag(tag))
            .max();
        Ok(Self {
            name: name.into(),
            max_required_glibc,
            mandatory,
        })
    }
}

/// Input parameters for [`can_stage_cachyos_kernel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachyosKernelRequest<'a> {
    /// Target CachyOS mirror repository tier (`"cachyos"`, `"cachyos-v3"`, `"cachyos-v4"`, `"cachyos-znver4"`).
    pub target_repo_tier: &'a str,
    /// Target kernel flavor track (`Standard`, `Lts`, `Eac`, etc.).
    pub track: KernelTrack,
    /// True when this operation atomically co-stages `cachyos-nvidia-userspace-norse` + DKMS/prebuilt.
    pub co_staging_cachyos_nvidia_master: bool,
    /// Optional target NVIDIA branch when staging on an NVIDIA host.
    pub target_nvidia_branch: Option<NvidiaDriverBranch>,
    /// Audited staged ELF binaries extracted prior to `.deb` assembly.
    pub staged_elf_audits: &'a [ElfBinaryAudit],
}

/// Pure, deterministic 6-step RustGuard verification gate for staging CachyOS kernels and
/// CachyOS Master of NVIDIA across Debian Sid/Forky/Trixie, MX 25, LMDE 7, and Devuan 6.
pub fn can_stage_cachyos_kernel(
    profile: &DistroProfile,
    gpus: &[PciNvidiaGpu],
    req: &CachyosKernelRequest<'_>,
) -> Result<ShieldVerdict, ShieldRefusal> {
    // Step 1: Distro, base generation, Pop!_OS kernelstub, and host glibc floor.
    let base_verdict = evaluate_cachyos_distro_base(profile);
    if let ShieldVerdict::HardBlock {
        block_code, reason, ..
    } = base_verdict
    {
        return Err(ShieldRefusal::DistroBlocked {
            permit_id: CachyosKernelStageAndApply::ID,
            distro: profile.kind,
            init: profile.init,
            code: block_code,
            reason,
        });
    }

    // Step 2: Strict CPU microarchitecture tier lock (`x86_64` / `v3` / `v4` / `znver4`).
    let host_cpu = profile
        .abi
        .cpu_level
        .ok_or_else(|| ShieldRefusal::AbiOrHardwareIncompatible {
            permit_id: CachyosKernelStageAndApply::ID,
            detail: "Cannot verify host CPU microarchitecture level from /proc/cpuinfo.".to_owned(),
        })?;
    cachyos::assert_kernel_tier_lock(host_cpu, req.target_repo_tier).map_err(|detail| {
        ShieldRefusal::AbiOrHardwareIncompatible {
            permit_id: CachyosKernelStageAndApply::ID,
            detail,
        }
    })?;

    // Step 3: Bootloader & EAC UEFI check.
    if profile.boot_governance == BootGovernance::PopOsKernelstub {
        return Err(ShieldRefusal::DistroBlocked {
            permit_id: CachyosKernelStageAndApply::ID,
            distro: profile.kind,
            init: profile.init,
            code: "popos-kernelstub-lock",
            reason: "Pop!_OS kernelstub bootloader lock forbids CachyOS kernels.".to_owned(),
        });
    }
    if req.track == KernelTrack::Eac && !profile.efi_booted {
        return Err(ShieldRefusal::AbiOrHardwareIncompatible {
            permit_id: CachyosKernelStageAndApply::ID,
            detail: "CachyOS EAC Linux v2 requires UEFI boot (/sys/firmware/efi).".to_owned(),
        });
    }

    // Step 4: NVIDIA Master Coherence Gate (allows Trixie / MX 25 / LMDE 7 / Devuan 6 when
    // CachyOS is Master of NVIDIA and GPU >= Maxwell!).
    let has_nvidia = !gpus.is_empty() || profile.nvidia_gpu_present;
    if !gpus.is_empty() {
        match nvidia::advise_driver_for_hardware(gpus) {
            RustGuardDriverAdvice::RefuseUseNouveau { reason, .. }
            | RustGuardDriverAdvice::BlockedIncompatibleMix { reason, .. } => {
                return Err(ShieldRefusal::AbiOrHardwareIncompatible {
                    permit_id: CachyosKernelStageAndApply::ID,
                    detail: reason,
                });
            }
            RustGuardDriverAdvice::Offer {
                effective_generation,
                ..
            } => {
                if matches!(
                    effective_generation,
                    NvidiaGeneration::Legacy | NvidiaGeneration::Kepler470xx
                ) {
                    return Err(ShieldRefusal::AbiOrHardwareIncompatible {
                        permit_id: CachyosKernelStageAndApply::ID,
                        detail: "NVIDIA GPU predates Maxwell (Kepler/Legacy < 580xx); CachyOS kernels 6.18+ have no supported prebuilt/open NVIDIA driver.".to_owned(),
                    });
                }
            }
            RustGuardDriverAdvice::NoNvidiaGpu => {}
        }
    }

    if has_nvidia {
        let master_active =
            profile.cachyos_nvidia_master_installed || req.co_staging_cachyos_nvidia_master;
        if !master_active && (profile.base == DebianBase::Trixie13 || profile.base.is_ubuntu_base()) {
            return Err(ShieldRefusal::AbiOrHardwareIncompatible {
                permit_id: CachyosKernelStageAndApply::ID,
                detail: if profile.base.is_ubuntu_base() {
                    "Ubuntu-family hosts with an NVIDIA GPU must co-stage CachyOS NVIDIA Master (userspace + prebuilt/DKMS) to replace Ubuntu nvidia-driver-* / linux-modules-nvidia-* cleanly without ABI mismatch.".to_owned()
                } else {
                    "Host uses Debian 13 stock NVIDIA 550.x, which cannot match CachyOS kernels. Co-stage CachyOS NVIDIA Master (userspace + prebuilt/DKMS) to install safely.".to_owned()
                },
            });
        }
    }

    // Step 5: Staged ELF `GLIBC_*` vs host `libc.so.6` `SHT_GNU_VERDEF` verification.
    if let Some(host_glibc) = profile.abi.max_glibc_amd64 {
        for elf in req.staged_elf_audits {
            if let Some(req_glibc) = elf.max_required_glibc
                && req_glibc > host_glibc
                && elf.mandatory
            {
                return Err(ShieldRefusal::AbiOrHardwareIncompatible {
                    permit_id: CachyosKernelStageAndApply::ID,
                    detail: format!(
                        "Staged binary '{}' requires GLIBC_{req_glibc}, exceeding host libc.so.6 maximum GLIBC_{host_glibc}.",
                        elf.name
                    ),
                });
            }
        }
    } else if !req.staged_elf_audits.is_empty() {
        return Err(ShieldRefusal::AbiOrHardwareIncompatible {
            permit_id: CachyosKernelStageAndApply::ID,
            detail: "Cannot verify staged ELF GLIBC_* compatibility because host libc.so.6 SHT_GNU_VERDEF could not be read.".to_owned(),
        });
    }

    // Step 6: Return evaluated distro verdict (`Allow`, `AllowWithNote`, or `WarnGate`).
    Ok(base_verdict)
}

// ---------------------------------------------------------------------------
// Pre-Write Script Hygiene & PermittedFs<'a, K>
// ---------------------------------------------------------------------------

/// Validates a generated script payload before writing it to disk (`0755`):
/// - rejects empty payloads, NUL bytes, and CRLF (`\r\n`) line endings;
/// - requires an explicit shebang:
///   - `#!/bin/sh` or `#!/bin/bash` (or `#!/usr/bin/env bash`) must contain `set -eu` within the
///     first 25 lines;
///   - `#!/usr/bin/python3` must include `-I` isolated mode flag.
pub fn validate_script_payload(
    permit_id: &'static str,
    logical_path: &Path,
    bytes: &[u8],
) -> Result<(), ShieldRefusal> {
    let path_str = norm_path(logical_path);
    if bytes.is_empty() {
        return Err(ShieldRefusal::ScriptPreflightFailed {
            permit_id,
            path: path_str,
            detail: "script payload is empty".to_owned(),
        });
    }
    if bytes.contains(&0) {
        return Err(ShieldRefusal::ScriptPreflightFailed {
            permit_id,
            path: path_str,
            detail: "script payload contains NUL byte".to_owned(),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ShieldRefusal::ScriptPreflightFailed {
        permit_id,
        path: path_str.clone(),
        detail: "script payload is not valid UTF-8".to_owned(),
    })?;
    if text.contains("\r\n") {
        return Err(ShieldRefusal::ScriptPreflightFailed {
            permit_id,
            path: path_str,
            detail: "script payload contains CRLF line endings".to_owned(),
        });
    }
    let first_line = text.lines().next().unwrap_or("");
    if !first_line.starts_with("#!") {
        return Err(ShieldRefusal::ScriptPreflightFailed {
            permit_id,
            path: path_str,
            detail: "script payload is missing #! shebang".to_owned(),
        });
    }
    if first_line.starts_with("#!/bin/sh")
        || first_line.starts_with("#!/usr/bin/sh")
        || first_line.starts_with("#!/bin/bash")
        || first_line.starts_with("#!/usr/bin/bash")
    {
        let has_strict_mode = text
            .lines()
            .take(25)
            .any(|l| {
                let t = l.trim();
                t == "set -eu"
                    || t.starts_with("set -eu ")
                    || t.starts_with("set -euo ")
                    || t == "set -e -u"
            });
        if !has_strict_mode {
            return Err(ShieldRefusal::ScriptPreflightFailed {
                permit_id,
                path: path_str,
                detail: "shell script must enable 'set -eu' within the first 25 lines".to_owned(),
            });
        }
    } else if first_line.contains("python3") {
        let tokens: Vec<&str> = first_line.split_whitespace().collect();
        if !tokens.iter().any(|t| *t == "-I" || t.starts_with("-I")) {
            return Err(ShieldRefusal::ScriptPreflightFailed {
                permit_id,
                path: path_str,
                detail: "python3 root script must use isolated '-I' flag in shebang".to_owned(),
            });
        }
    }
    Ok(())
}

/// Capability-gated filesystem writer that requires an unforgeable [`RustGuardPermit<K>`]
/// and enforces `K::allows_target_path()`, symlink rejection, and atomic `O_NOFOLLOW` writes.
pub struct PermittedFs<'a, K: PermitKind> {
    sysroot: &'a SysRoot,
    profile: &'a DistroProfile,
    permit: &'a RustGuardPermit<K>,
}

impl<'a, K: PermitKind> PermittedFs<'a, K> {
    /// Creates a capability-gated writer bound to `sysroot`, `profile`, and `permit`.
    pub fn new(
        sysroot: &'a SysRoot,
        profile: &'a DistroProfile,
        permit: &'a RustGuardPermit<K>,
    ) -> Self {
        Self {
            sysroot,
            profile,
            permit,
        }
    }

    /// Returns the verified host [`InitKind`] carried by the permit.
    #[must_use]
    pub const fn init_kind(&self) -> InitKind {
        self.permit.init_kind()
    }

    fn check_stage_and_path(&self, logical_path: &Path) -> Result<(), ShieldRefusal> {
        if self.permit.stage() != PermitStage::Stage2HelperLiveRoot {
            return Err(ShieldRefusal::InsufficientPermitStage {
                permit_id: K::ID,
                expected: PermitStage::Stage2HelperLiveRoot,
                actual: self.permit.stage(),
            });
        }
        if !K::allows_target_path(logical_path, self.profile) {
            return Err(ShieldRefusal::PathOutsidePermitScope {
                permit_id: K::ID,
                path: norm_path(logical_path),
            });
        }
        // Reject symlinks anywhere along the target path inside sysroot.
        let host = self.sysroot.path(logical_path);
        if let Ok(meta) = fs::symlink_metadata(&host)
            && meta.file_type().is_symlink()
        {
            return Err(ShieldRefusal::IoError {
                permit_id: K::ID,
                path: norm_path(logical_path),
                detail: "refusing to overwrite symlink target".to_owned(),
            });
        }
        Ok(())
    }

    /// Atomically writes a `0644` configuration/data file inside `K`'s allowlisted scope.
    pub fn write_atomic_0644(&self, logical_path: &Path, bytes: &[u8]) -> Result<(), ShieldRefusal> {
        self.write_atomic_mode(logical_path, bytes, 0o644)
    }

    /// Validates script hygiene and atomically writes a `0755` executable script inside `K`'s scope.
    pub fn write_script_0755(&self, logical_path: &Path, bytes: &[u8]) -> Result<(), ShieldRefusal> {
        self.check_stage_and_path(logical_path)?;
        validate_script_payload(K::ID, logical_path, bytes)?;
        self.write_atomic_mode(logical_path, bytes, 0o755)
    }

    fn write_atomic_mode(
        &self,
        logical_path: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), ShieldRefusal> {
        self.check_stage_and_path(logical_path)?;
        let host = self.sysroot.path(logical_path);
        let parent = host.parent().ok_or_else(|| ShieldRefusal::IoError {
            permit_id: K::ID,
            path: norm_path(logical_path),
            detail: "target path has no parent directory".to_owned(),
        })?;
        fs::create_dir_all(parent).map_err(|e| ShieldRefusal::IoError {
            permit_id: K::ID,
            path: norm_path(logical_path),
            detail: format!("failed to create parent dir: {e}"),
        })?;
        let fname = host
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("payload");
        let tmp = parent.join(format!(".{fname}.rustguard-tmp-{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc_o_nofollow())
            .open(&tmp)
            .map_err(|e| ShieldRefusal::IoError {
                permit_id: K::ID,
                path: norm_path(logical_path),
                detail: format!("failed to stage temp file: {e}"),
            })?;
        f.write_all(bytes).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ShieldRefusal::IoError {
                permit_id: K::ID,
                path: norm_path(logical_path),
                detail: format!("failed to write staged file: {e}"),
            }
        })?;
        f.sync_all().map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ShieldRefusal::IoError {
                permit_id: K::ID,
                path: norm_path(logical_path),
                detail: format!("failed to fsync staged file: {e}"),
            }
        })?;
        drop(f);
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        fs::rename(&tmp, &host).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ShieldRefusal::IoError {
                permit_id: K::ID,
                path: norm_path(logical_path),
                detail: format!("failed atomic rename: {e}"),
            }
        })?;
        Ok(())
    }
}

/// Linux `O_NOFOLLOW` constant without requiring `unsafe` or extra crates.
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
const fn libc_o_nofollow() -> i32 {
    0o100000
}

#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
const fn libc_o_nofollow() -> i32 {
    0o400000
}
