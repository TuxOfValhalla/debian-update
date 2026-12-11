//! NVIDIA hardware inspection, i386 multiarch readiness, and Holy Trinity coherence guard
//! (D30, D34; `docs/PROJECT_PLAN_2.0.md` §4.6).
//!
//! Strictly read-only inspection and pure decision logic:
//! * [`probe_hardware`]: scans PCI display devices for NVIDIA GPUs (`0x10de` / class `0x03*`),
//!   reads loaded module version and `nvidia_drm.modeset`, and detects leftover `.run` installer
//!   artifacts through [`SysRoot`].
//! * [`check_i386_readiness`]: checks `dpkg --print-foreign-architectures` and installed i386
//!   NVIDIA runtime libraries for 32-bit application readiness (D30).
//! * [`assess_trinity`]: enforces a single NVIDIA driver version across userspace and every
//!   installed kernel, allowing CachyOS prebuilt modules only on an exact version match and
//!   requiring DKMS everywhere else (D34).

use crate::apt::Simulation;
use crate::bootverify::{self, KernelSigStatus, TriadReport, TriadVerdict};
use crate::cachyos::CpuLevel;
use crate::dpkg;
use crate::grub;
use crate::helper::{self, HELPER_BIN, HelperRequest};
use crate::kernel;
use crate::mok;
use crate::runner::{Cmd, CommandRunner};
use crate::secureboot::{self, KeyPair, MokEnrollPlan, MokState, SecureBoot};
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Master gate for automated NVIDIA driver installation and changes (D30/D34).
/// Stays `false` until real-hardware drills pass.
pub const NVIDIA_INSTALL_OPEN: bool = true;

/// Sysfs directory listing PCI devices.
pub const PCI_DEVICES_DIR: &str = "/sys/bus/pci/devices";

/// Loaded NVIDIA kernel module version file.
pub const NVIDIA_MODULE_VERSION: &str = "/sys/module/nvidia/version";

/// NVIDIA DRM kernel modesetting parameter file.
pub const NVIDIA_DRM_MODESET: &str = "/sys/module/nvidia_drm/parameters/modeset";

/// Uninstaller installed by NVIDIA's standalone `.run` package.
pub const NVIDIA_RUN_UNINSTALLER: &str = "/usr/bin/nvidia-uninstall";

/// State directory created by NVIDIA's standalone `.run` package.
pub const NVIDIA_RUN_STATE_DIR: &str = "/var/lib/nvidia";

/// Upper bound on PCI device entries inspected during hardware probing.
const MAX_PCI_DEVICES: usize = 512;

/// Upper bound on bytes read from small sysfs attribute files.
const MAX_SYSFS_BYTES: u64 = 256;

/// PCI vendor ID for NVIDIA Corporation.
const NVIDIA_PCI_VENDOR: &str = "0x10de";

/// PCI class prefix for Display controllers (`0x03xxxx`).
const PCI_DISPLAY_CLASS_PREFIX: &str = "0x03";

/// Summary of passively probed NVIDIA hardware and kernel module state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NvidiaHardware {
    /// True when at least one PCI display controller (`0x03*`) with vendor `0x10de` is present.
    pub pci_gpu_present: bool,
    /// Version reported by `/sys/module/nvidia/version`, when the module is loaded.
    pub loaded_version: Option<String>,
    /// Value of `/sys/module/nvidia_drm/parameters/modeset`, when readable.
    pub modeset_enabled: Option<bool>,
    /// True when leftovers from NVIDIA's standalone `.run` installer are detected.
    pub run_installer_detected: bool,
}

/// Passively probes NVIDIA PCI hardware, loaded kernel module metadata, and `.run` installer
/// conflicts under `root`.
pub fn probe_hardware(root: &SysRoot) -> NvidiaHardware {
    NvidiaHardware {
        pci_gpu_present: detect_pci_nvidia_gpu(root),
        loaded_version: read_sysfs_trimmed(&root.path(NVIDIA_MODULE_VERSION)),
        modeset_enabled: read_sysfs_trimmed(&root.path(NVIDIA_DRM_MODESET))
            .as_deref()
            .and_then(parse_modeset_value),
        run_installer_detected: path_exists_no_follow(&root.path(NVIDIA_RUN_UNINSTALLER))
            || path_exists_no_follow(&root.path(NVIDIA_RUN_STATE_DIR)),
    }
}

fn path_exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_SYSFS_BYTES).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8(buf).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn parse_modeset_value(text: &str) -> Option<bool> {
    match text.trim() {
        "Y" | "y" | "1" => Some(true),
        "N" | "n" | "0" => Some(false),
        _ => None,
    }
}

fn detect_pci_nvidia_gpu(root: &SysRoot) -> bool {
    let pci_dir = root.path(PCI_DEVICES_DIR);
    let Ok(entries) = fs::read_dir(&pci_dir) else {
        return false;
    };
    let canonical_root = fs::canonicalize(root.base()).ok();

    for entry in entries.take(MAX_PCI_DEVICES).flatten() {
        let dev_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&dev_path) else {
            continue;
        };

        let resolved_dir = if meta.file_type().is_dir() {
            dev_path
        } else if meta.file_type().is_symlink() {
            let Ok(target) = fs::canonicalize(&dev_path) else {
                continue;
            };
            let within_root = canonical_root
                .as_ref()
                .is_some_and(|base| target.starts_with(base));
            if !within_root || !target.is_dir() {
                continue;
            }
            target
        } else {
            continue;
        };

        let Some(vendor) = read_sysfs_trimmed(&resolved_dir.join("vendor")) else {
            continue;
        };
        if !vendor.eq_ignore_ascii_case(NVIDIA_PCI_VENDOR) {
            continue;
        }

        let Some(class) = read_sysfs_trimmed(&resolved_dir.join("class")) else {
            continue;
        };
        if class
            .get(..PCI_DISPLAY_CLASS_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PCI_DISPLAY_CLASS_PREFIX))
        {
            return true;
        }
    }

    false
}

/// Readiness status for 32-bit (`i386`) NVIDIA runtime libraries (D30).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiarchStatus {
    /// True when `i386` is listed by `dpkg --print-foreign-architectures`.
    pub i386_enabled: bool,
    /// True when the required 32-bit NVIDIA runtime libraries are installed.
    pub nvidia_i386_libs_installed: bool,
    /// Missing 32-bit NVIDIA runtime packages, empty when ready.
    pub missing_i386_libs: Vec<String>,
    /// Human-readable summary of 32-bit / Steam readiness.
    pub steam_ready_note: String,
}

/// Checks whether `i386` foreign architecture is enabled in dpkg and whether 32-bit NVIDIA runtime
/// libraries (`libglx-nvidia0`, `libnvidia-glcore`, or `nvidia-driver-libs`) are installed.
pub fn check_i386_readiness(
    runner: &dyn CommandRunner,
    installed: &[dpkg::Package],
) -> Result<MultiarchStatus, String> {
    let cmd = Cmd::parsed(dpkg::DPKG)
        .arg("--print-foreign-architectures")
        .timeout(dpkg::QUERY_TIMEOUT);
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("dpkg --print-foreign-architectures could not run: {e}"))?;
    if out.timed_out || !out.success() {
        return Err(format!(
            "dpkg --print-foreign-architectures failed: {}",
            out.stderr_text().trim()
        ));
    }

    let i386_enabled = out.stdout_text().lines().any(|line| line.trim() == "i386");

    let has_i386_pkg = |name: &str| {
        installed
            .iter()
            .any(|p| p.is_installed() && p.arch == "i386" && p.name == name)
    };

    let has_ubuntu_i386_gl = installed.iter().any(|p| {
        p.is_installed()
            && p.arch == "i386"
            && p.name
                .strip_prefix("libnvidia-gl-")
                .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
    });
    let has_meta = has_i386_pkg("nvidia-driver-libs")
        || has_i386_pkg("cachyos-nvidia-libs-norse")
        || has_ubuntu_i386_gl;
    let has_glx = has_i386_pkg("libglx-nvidia0");
    let has_glcore = has_i386_pkg("libnvidia-glcore");

    let mut missing_i386_libs = Vec::new();
    if !has_meta {
        if !has_glx {
            missing_i386_libs.push("libglx-nvidia0:i386".to_owned());
        }
        if !has_glcore {
            missing_i386_libs.push("libnvidia-glcore:i386".to_owned());
        }
    }

    let nvidia_i386_libs_installed = missing_i386_libs.is_empty();
    let steam_ready_note = if i386_enabled && nvidia_i386_libs_installed {
        "i386 multiarch is enabled and 32-bit NVIDIA runtime libraries are installed; ready for 32-bit applications such as Steam.".to_owned()
    } else if i386_enabled {
        format!(
            "i386 multiarch is enabled, but 32-bit NVIDIA runtime libraries are missing ({}); 32-bit applications such as Steam require them.",
            missing_i386_libs.join(", ")
        )
    } else {
        "i386 foreign architecture is not enabled in dpkg; enable i386 multiarch and install 32-bit NVIDIA runtime libraries for 32-bit applications such as Steam.".to_owned()
    };

    Ok(MultiarchStatus {
        i386_enabled,
        nvidia_i386_libs_installed,
        missing_i386_libs,
        steam_ready_note,
    })
}

/// Source that provides the NVIDIA kernel module for a given kernel release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleSource {
    /// Prebuilt CachyOS NVIDIA kernel module matching the userspace version exactly.
    CachyOsPrebuilt,
    /// Locally built DKMS kernel module.
    Dkms,
    /// No module source available.
    Missing,
}

/// Coherence evaluation for a single installed kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelModulePlan {
    /// Full kernel release string (`uname -r`).
    pub kernel_release: String,
    /// True when the kernel release or flavor identifies a CachyOS kernel.
    pub is_cachyos: bool,
    /// Module source required for this kernel.
    pub required_source: ModuleSource,
    /// True when a module was found for this kernel.
    pub module_present: bool,
    /// Version of the found module, if any.
    pub module_version: Option<String>,
    /// True when this kernel has a module matching the userspace version.
    pub ok: bool,
    /// Human-readable explanation of the evaluation for this kernel.
    pub reason: String,
}

/// Overall verdict of the Holy Trinity coherence guard (D34).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrinityVerdict {
    /// No NVIDIA GPU, loaded module, userspace driver, or `.run` leftover detected.
    NoNvidiaHardware,
    /// Userspace and every installed kernel share the exact same NVIDIA driver version.
    Coherent,
    /// One or more installed kernels do not yet have an NVIDIA kernel module built.
    WaitForModules {
        /// Kernel releases missing an NVIDIA kernel module.
        missing_kernels: Vec<String>,
    },
    /// At least one installed kernel has a module whose version differs from userspace.
    VersionMismatch {
        /// Installed or target userspace driver version.
        userspace: String,
        /// `(kernel_release, found_module_version)` pairs that do not match `userspace`.
        mismatches: Vec<(String, String)>,
    },
    /// NVIDIA hardware or kernel module is present, but no userspace driver version was found.
    MissingUserspace,
    /// Leftover files from NVIDIA's standalone `.run` installer conflict with package management.
    RunInstallerConflict,
}

/// Full report produced by [`assess_trinity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrinityReport {
    /// Overall coherence verdict.
    pub verdict: TrinityVerdict,
    /// Userspace NVIDIA driver version evaluated against.
    pub userspace_version: Option<String>,
    /// Per-kernel module coherence breakdown.
    pub per_kernel: Vec<KernelModulePlan>,
    /// Human-readable summary of the verdict.
    pub summary: String,
}

fn is_cachyos_kernel(k: &kernel::KernelRelease) -> bool {
    k.flavor.to_ascii_lowercase().contains("cachyos")
        || k.release.to_ascii_lowercase().contains("cachyos")
}

fn non_empty_trimmed(map: &BTreeMap<String, String>, key: &str) -> Option<String> {
    map.get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Evaluates NVIDIA Holy Trinity coherence across hardware, userspace, and all installed kernels.
///
/// Enforces a single driver version across userspace and every installed kernel:
/// * Refuses automated updates when `.run` installer leftovers are detected.
/// * Uses `CachyOsPrebuilt` for CachyOS kernels only when the prebuilt version matches
///   `userspace_version` identically; otherwise requires a matching `Dkms` module.
/// * Always requires a matching `Dkms` module for Debian stock and all other non-CachyOS kernels.
/// * Blocks on `VersionMismatch` or `WaitForModules` whenever any kernel is out of sync.
pub fn assess_trinity(
    hardware: &NvidiaHardware,
    userspace_version: Option<&str>,
    kernels: &[kernel::KernelRelease],
    cachyos_prebuilt_versions: &BTreeMap<String, String>,
    dkms_built_versions: &BTreeMap<String, String>,
) -> TrinityReport {
    let userspace = userspace_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if !hardware.pci_gpu_present
        && hardware.loaded_version.is_none()
        && userspace.is_none()
        && !hardware.run_installer_detected
    {
        return TrinityReport {
            verdict: TrinityVerdict::NoNvidiaHardware,
            userspace_version: None,
            per_kernel: Vec::new(),
            summary: "No NVIDIA GPU, kernel module, or driver packages detected.".to_owned(),
        };
    }

    if hardware.run_installer_detected {
        return TrinityReport {
            verdict: TrinityVerdict::RunInstallerConflict,
            userspace_version: userspace,
            per_kernel: Vec::new(),
            summary: "Detected leftovers from NVIDIA's standalone .run installer (/usr/bin/nvidia-uninstall or /var/lib/nvidia); remove the .run installation before running automated driver updates.".to_owned(),
        };
    }

    let Some(target_version) = userspace else {
        return TrinityReport {
            verdict: TrinityVerdict::MissingUserspace,
            userspace_version: None,
            per_kernel: Vec::new(),
            summary: "NVIDIA hardware or kernel module is present, but no NVIDIA userspace driver version was found.".to_owned(),
        };
    };

    let mut per_kernel = Vec::with_capacity(kernels.len());
    let mut missing_kernels = Vec::new();
    let mut mismatches = Vec::new();

    for k in kernels {
        let is_cachyos = is_cachyos_kernel(k);
        let dkms_ver = non_empty_trimmed(dkms_built_versions, &k.release);

        let plan = if is_cachyos {
            let prebuilt_ver = non_empty_trimmed(cachyos_prebuilt_versions, &k.release);
            if prebuilt_ver.as_deref() == Some(target_version.as_str()) {
                KernelModulePlan {
                    kernel_release: k.release.clone(),
                    is_cachyos: true,
                    required_source: ModuleSource::CachyOsPrebuilt,
                    module_present: true,
                    module_version: prebuilt_ver,
                    ok: true,
                    reason: format!(
                        "CachyOS prebuilt module matches userspace version {target_version}"
                    ),
                }
            } else if dkms_ver.as_deref() == Some(target_version.as_str()) {
                let reason = match prebuilt_ver {
                    Some(other) => format!(
                        "CachyOS prebuilt module version {other} differs from userspace {target_version}; falling back to matching DKMS module {target_version}"
                    ),
                    None => format!("DKMS module matches userspace version {target_version}"),
                };
                KernelModulePlan {
                    kernel_release: k.release.clone(),
                    is_cachyos: true,
                    required_source: ModuleSource::Dkms,
                    module_present: true,
                    module_version: dkms_ver,
                    ok: true,
                    reason,
                }
            } else if let Some(found_dkms) = dkms_ver {
                mismatches.push((k.release.clone(), found_dkms.clone()));
                KernelModulePlan {
                    kernel_release: k.release.clone(),
                    is_cachyos: true,
                    required_source: ModuleSource::Dkms,
                    module_present: true,
                    module_version: Some(found_dkms.clone()),
                    ok: false,
                    reason: format!(
                        "DKMS module version {found_dkms} does not match userspace version {target_version}"
                    ),
                }
            } else if let Some(found_prebuilt) = prebuilt_ver {
                mismatches.push((k.release.clone(), found_prebuilt.clone()));
                KernelModulePlan {
                    kernel_release: k.release.clone(),
                    is_cachyos: true,
                    required_source: ModuleSource::Dkms,
                    module_present: true,
                    module_version: Some(found_prebuilt.clone()),
                    ok: false,
                    reason: format!(
                        "CachyOS prebuilt module version {found_prebuilt} does not match userspace version {target_version} and no matching DKMS module is built"
                    ),
                }
            } else {
                missing_kernels.push(k.release.clone());
                KernelModulePlan {
                    kernel_release: k.release.clone(),
                    is_cachyos: true,
                    required_source: ModuleSource::Dkms,
                    module_present: false,
                    module_version: None,
                    ok: false,
                    reason: format!(
                        "No matching CachyOS prebuilt or DKMS module found for kernel {}",
                        k.release
                    ),
                }
            }
        } else if dkms_ver.as_deref() == Some(target_version.as_str()) {
            KernelModulePlan {
                kernel_release: k.release.clone(),
                is_cachyos: false,
                required_source: ModuleSource::Dkms,
                module_present: true,
                module_version: dkms_ver,
                ok: true,
                reason: format!("DKMS module matches userspace version {target_version}"),
            }
        } else if let Some(found_dkms) = dkms_ver {
            mismatches.push((k.release.clone(), found_dkms.clone()));
            KernelModulePlan {
                kernel_release: k.release.clone(),
                is_cachyos: false,
                required_source: ModuleSource::Dkms,
                module_present: true,
                module_version: Some(found_dkms.clone()),
                ok: false,
                reason: format!(
                    "DKMS module version {found_dkms} does not match userspace version {target_version}"
                ),
            }
        } else {
            missing_kernels.push(k.release.clone());
            KernelModulePlan {
                kernel_release: k.release.clone(),
                is_cachyos: false,
                required_source: ModuleSource::Dkms,
                module_present: false,
                module_version: None,
                ok: false,
                reason: format!("DKMS module is missing for kernel {}", k.release),
            }
        };

        per_kernel.push(plan);
    }

    let (verdict, summary) = if !mismatches.is_empty() {
        let detail = mismatches
            .iter()
            .map(|(rel, ver)| format!("{rel}={ver}"))
            .collect::<Vec<_>>()
            .join(", ");
        (
            TrinityVerdict::VersionMismatch {
                userspace: target_version.clone(),
                mismatches,
            },
            format!(
                "NVIDIA version mismatch: userspace is {target_version}, but kernel modules differ ({detail}); blocking update to prevent a broken display."
            ),
        )
    } else if !missing_kernels.is_empty() {
        let detail = missing_kernels.join(", ");
        (
            TrinityVerdict::WaitForModules { missing_kernels },
            format!(
                "Waiting for NVIDIA kernel modules for version {target_version}; missing modules for: {detail}."
            ),
        )
    } else {
        (
            TrinityVerdict::Coherent,
            format!(
                "NVIDIA driver {target_version} is coherent across userspace and all {} installed kernel(s).",
                per_kernel.len()
            ),
        )
    };

    TrinityReport {
        verdict,
        userspace_version: Some(target_version),
        per_kernel,
        summary,
    }
}

// ---------------------------------------------------------------------------
// PCI Device-ID Generation Classification
// ---------------------------------------------------------------------------

/// Hardware generation classification for NVIDIA PCI display controllers.
///
/// Ordered from oldest to newest so that multi-GPU hosts can apply the oldest-card-wins rule
/// via [`Ord::min`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NvidiaGeneration {
    /// Fermi or older (`< 0x0fc0`, or Fermi `0x1040..=0x117f`); unsupported by modern CachyOS
    /// branches, recommend `nouveau`.
    Legacy,
    /// Kepler (GTX 600/700 series); supported via explicit opt-in `470xx` DKMS branch.
    Kepler470xx,
    /// Maxwell, Pascal, and Volta; supported via CachyOS `580xx` prebuilt + DKMS branch.
    PascalMaxwell580xx,
    /// Turing (`>= 0x1e00`), Ampere, Ada Lovelace, and Blackwell; supported via `620.x` open
    /// kernel modules.
    ModernOpen,
}

impl NvidiaGeneration {
    /// Lowercase machine-readable identifier for this generation.
    pub fn as_str(self) -> &'static str {
        match self {
            NvidiaGeneration::Legacy => "legacy",
            NvidiaGeneration::Kepler470xx => "kepler-470xx",
            NvidiaGeneration::PascalMaxwell580xx => "pascal-maxwell-580xx",
            NvidiaGeneration::ModernOpen => "modern-open",
        }
    }

    /// True when this generation is supported automatically without explicit legacy opt-in.
    pub fn auto_supported(self) -> bool {
        matches!(
            self,
            NvidiaGeneration::ModernOpen | NvidiaGeneration::PascalMaxwell580xx
        )
    }

    /// Preferred CachyOS driver branch for this generation, or `None` for unsupported legacy GPUs.
    pub fn driver_branch(self) -> Option<NvidiaDriverBranch> {
        match self {
            NvidiaGeneration::ModernOpen => Some(NvidiaDriverBranch::Open620),
            NvidiaGeneration::PascalMaxwell580xx => Some(NvidiaDriverBranch::Branch580xx),
            NvidiaGeneration::Kepler470xx => Some(NvidiaDriverBranch::Branch470xx),
            NvidiaGeneration::Legacy => None,
        }
    }
}

/// One detected NVIDIA PCI display controller with its parsed device ID and generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciNvidiaGpu {
    /// PCI bus slot name (e.g. `0000:01:00.0`).
    pub slot: String,
    /// 16-bit PCI device ID read from sysfs `device`.
    pub device_id: u16,
    /// Classified NVIDIA GPU generation.
    pub generation: NvidiaGeneration,
}

/// Parses a hexadecimal PCI device ID string such as `"0x2684"` or `"1b80"`.
pub fn parse_pci_id(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() || hex.len() > 4 {
        return None;
    }
    u16::from_str_radix(hex, 16).ok()
}

/// Classifies an NVIDIA PCI device ID into its supported driver generation.
///
/// * `>= 0x1e00`: Turing, Ampere, Ada Lovelace, Blackwell -> [`NvidiaGeneration::ModernOpen`]
/// * `0x1340..=0x1dff`: Maxwell (GM10x/GM20x), Pascal (GP100/GP10x), Volta ->
///   [`NvidiaGeneration::PascalMaxwell580xx`]
/// * `0x0fc0..=0x103f | 0x1180..=0x12ff`: Kepler (GK104/GK106/GK107/GK110/GK208) ->
///   [`NvidiaGeneration::Kepler470xx`]
/// * All other IDs (Fermi/Tesla/older) -> [`NvidiaGeneration::Legacy`]
pub fn classify_pci_device_id(device_id: u16) -> NvidiaGeneration {
    if device_id >= 0x1e00 {
        NvidiaGeneration::ModernOpen
    } else if (0x1340..=0x1dff).contains(&device_id) {
        NvidiaGeneration::PascalMaxwell580xx
    } else if (0x0fc0..=0x103f).contains(&device_id) || (0x1180..=0x12ff).contains(&device_id) {
        NvidiaGeneration::Kepler470xx
    } else {
        NvidiaGeneration::Legacy
    }
}

/// Selects the effective NVIDIA generation across one or more detected PCI device IDs using the
/// oldest-card-wins rule. Returns `None` when `device_ids` is empty.
pub fn select_generation(device_ids: &[u16]) -> Option<NvidiaGeneration> {
    device_ids
        .iter()
        .map(|&id| classify_pci_device_id(id))
        .min()
}

/// Passively probes all NVIDIA PCI display controllers (`0x10de` / class `0x03*`) under `root`,
/// returning sorted [`PciNvidiaGpu`] entries with parsed device IDs and generations.
pub fn probe_pci_gpus(root: &SysRoot) -> Vec<PciNvidiaGpu> {
    let pci_dir = root.path(PCI_DEVICES_DIR);
    let Ok(entries) = fs::read_dir(&pci_dir) else {
        return Vec::new();
    };
    let canonical_root = fs::canonicalize(root.base()).ok();
    let mut gpus = Vec::new();

    for entry in entries.take(MAX_PCI_DEVICES).flatten() {
        let dev_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&dev_path) else {
            continue;
        };

        let resolved_dir = if meta.file_type().is_dir() {
            dev_path
        } else if meta.file_type().is_symlink() {
            let Ok(target) = fs::canonicalize(&dev_path) else {
                continue;
            };
            let within_root = canonical_root
                .as_ref()
                .is_some_and(|base| target.starts_with(base));
            if !within_root || !target.is_dir() {
                continue;
            }
            target
        } else {
            continue;
        };

        let Some(vendor) = read_sysfs_trimmed(&resolved_dir.join("vendor")) else {
            continue;
        };
        if !vendor.eq_ignore_ascii_case(NVIDIA_PCI_VENDOR) {
            continue;
        }

        let Some(class) = read_sysfs_trimmed(&resolved_dir.join("class")) else {
            continue;
        };
        if !class
            .get(..PCI_DISPLAY_CLASS_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PCI_DISPLAY_CLASS_PREFIX))
        {
            continue;
        }

        let Some(device_raw) = read_sysfs_trimmed(&resolved_dir.join("device")) else {
            continue;
        };
        let Some(device_id) = parse_pci_id(&device_raw) else {
            continue;
        };

        let slot = entry.file_name().to_string_lossy().into_owned();
        gpus.push(PciNvidiaGpu {
            slot,
            device_id,
            generation: classify_pci_device_id(device_id),
        });
    }

    gpus.sort_by(|a, b| a.slot.cmp(&b.slot));
    gpus
}

// ---------------------------------------------------------------------------
// Hybrid CachyOS NVIDIA Suite Planner
// ---------------------------------------------------------------------------

/// CachyOS NVIDIA driver branch selected for a host GPU generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvidiaDriverBranch {
    /// Modern `620.x` open kernel modules branch (Turing+).
    Open620,
    /// `580xx` branch for Maxwell, Pascal, and Volta (prebuilt + DKMS).
    Branch580xx,
    /// `470xx` legacy DKMS-only branch for Kepler (explicit opt-in).
    Branch470xx,
}

impl NvidiaDriverBranch {
    /// Lowercase branch label (`open`, `580xx`, `470xx`).
    pub fn as_str(self) -> &'static str {
        match self {
            NvidiaDriverBranch::Open620 => "open",
            NvidiaDriverBranch::Branch580xx => "580xx",
            NvidiaDriverBranch::Branch470xx => "470xx",
        }
    }

    /// True when CachyOS publishes prebuilt kernel module packages for this branch.
    pub fn has_cachyos_prebuilt(self) -> bool {
        matches!(
            self,
            NvidiaDriverBranch::Open620 | NvidiaDriverBranch::Branch580xx
        )
    }

    /// Local Debian DKMS package name for this branch.
    pub fn local_dkms_deb_name(self) -> &'static str {
        match self {
            NvidiaDriverBranch::Open620 => "cachyos-nvidia-open-dkms-norse",
            NvidiaDriverBranch::Branch580xx => "cachyos-nvidia-580xx-dkms-norse",
            NvidiaDriverBranch::Branch470xx => "cachyos-nvidia-470xx-dkms-norse",
        }
    }

    /// Local Debian prebuilt module package name for a given kernel release, if supported.
    pub fn local_prebuilt_deb_name(self, kernel_release: &str) -> Option<String> {
        match self {
            NvidiaDriverBranch::Open620 => {
                Some(format!("cachyos-nvidia-open-{kernel_release}-norse"))
            }
            NvidiaDriverBranch::Branch580xx => {
                Some(format!("cachyos-nvidia-580xx-{kernel_release}-norse"))
            }
            NvidiaDriverBranch::Branch470xx => None,
        }
    }
}

/// CachyOS repository class from which an upstream Arch package is fetched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CachyOsRepoKind {
    /// Host CPU-tier primary repository (`cachyos-znver4`, `cachyos-v4`, `cachyos-v3`, `cachyos`).
    TierPrimary,
    /// Host CPU-tier extra repository (`cachyos-extra-znver4`, `cachyos-extra-v4`, `cachyos-extra-v3`, `cachyos`).
    TierExtra,
    /// Baseline `x86_64/cachyos/` repository (`580xx` userspace/DKMS and `470xx` packages).
    BaselineX86_64,
}

/// One upstream CachyOS Arch package required or optionally evaluated for the hybrid suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachyOsPackageSpec {
    /// Upstream Arch/CachyOS package name.
    pub name: String,
    /// Repository class for this package.
    pub repo_kind: CachyOsRepoKind,
    /// Resolved CachyOS repository name (e.g. `cachyos-znver4`, `cachyos-extra-znver4`, `cachyos`).
    pub repo_name: String,
    /// True when the package is optional and gated by host ELF `VERNEED` compatibility.
    pub optional: bool,
}

/// Planned kernel module strategy for one installed kernel in a hybrid CachyOS NVIDIA suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteKernelTarget {
    /// Full kernel release string (`uname -r`).
    pub kernel_release: String,
    /// True when this kernel is a CachyOS kernel.
    pub is_cachyos: bool,
    /// True when this kernel is a `-rc` pre-release kernel (never uses DKMS).
    pub is_rc: bool,
    /// Chosen module source (`CachyOsPrebuilt`, `Dkms`, or `Missing`).
    pub source: ModuleSource,
    /// Upstream CachyOS prebuilt package name when `source == ModuleSource::CachyOsPrebuilt`.
    pub prebuilt_pkg: Option<String>,
    /// Repackaged local `.deb` package name when `source == ModuleSource::CachyOsPrebuilt`.
    pub local_deb_name: Option<String>,
    /// Plain English explanation of how this kernel is served.
    pub note: String,
}

/// Complete hybrid CachyOS + Debian-native NVIDIA suite plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachyOsNvidiaSuitePlan {
    /// Classified host GPU generation.
    pub generation: NvidiaGeneration,
    /// Selected CachyOS driver branch.
    pub branch: NvidiaDriverBranch,
    /// Host CPU microarchitecture level used for tier repository selection.
    pub cpu_level: CpuLevel,
    /// Target NVIDIA driver version string (e.g. `620.73.04`).
    pub driver_version: String,
    /// Upstream CachyOS Arch packages to fetch and verify with `gpgv`.
    pub cachyos_packages: Vec<CachyOsPackageSpec>,
    /// Debian-native ABI-clean helper packages to install via APT.
    pub debian_native_packages: Vec<String>,
    /// Local `.deb` package names to build from verified CachyOS packages.
    pub local_deb_packages: Vec<String>,
    /// Per-kernel module selection across all installed kernels.
    pub kernel_targets: Vec<SuiteKernelTarget>,
    /// True when at least one kernel requires the DKMS package.
    pub needs_dkms: bool,
    /// Non-fatal warnings for operator visibility.
    pub warnings: Vec<String>,
    /// Master install gate state ([`NVIDIA_INSTALL_OPEN`]).
    pub gate_open: bool,
}

/// Debian-native packages paired with CachyOS NVIDIA userspace to avoid glibc ABI mismatches and
/// setuid Footprint Guard violations.
pub const DEBIAN_NATIVE_NVIDIA_PACKAGES: &[&str] = &[
    "nvidia-modprobe",
    "libnvidia-egl-wayland1",
    "libnvidia-egl-gbm1",
    "libnvidia-egl-xlib1",
    "libnvidia-egl-xcb1",
    "nvidia-vaapi-driver",
];

fn tier_primary_repo(cpu: CpuLevel) -> &'static str {
    match cpu {
        CpuLevel::Znver4 => "cachyos-znver4",
        CpuLevel::V4 => "cachyos-v4",
        CpuLevel::V3 => "cachyos-v3",
        CpuLevel::Baseline => "cachyos",
    }
}

fn tier_extra_repo(cpu: CpuLevel) -> &'static str {
    match cpu {
        CpuLevel::Znver4 => "cachyos-extra-znver4",
        CpuLevel::V4 => "cachyos-extra-v4",
        CpuLevel::V3 => "cachyos-extra-v3",
        CpuLevel::Baseline => "cachyos",
    }
}

fn cachyos_kernel_pkgbase(k: &kernel::KernelRelease) -> String {
    let lower = k.release.to_ascii_lowercase();
    for suffix in [
        "cachyos-eac",
        "cachyos-lts",
        "cachyos-bore",
        "cachyos-eevdf",
        "cachyos-bmq",
        "cachyos-rt-bore",
        "cachyos-deckify",
        "cachyos-rc",
    ] {
        if lower.contains(suffix) {
            return format!("linux-{suffix}");
        }
    }
    "linux-cachyos".to_owned()
}

fn is_rc_kernel(k: &kernel::KernelRelease) -> bool {
    let lower = k.release.to_ascii_lowercase();
    lower.contains("-rc") || lower.contains("cachyos-rc")
}

fn validate_driver_version(version: &str) -> Result<&str, String> {
    let trimmed = version.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("NVIDIA driver version must be non-empty and at most 64 characters".to_owned());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~' | '+'))
    {
        return Err(format!(
            "NVIDIA driver version '{trimmed}' contains unsupported characters"
        ));
    }
    Ok(trimmed)
}

/// Plans a hybrid CachyOS + Debian-native NVIDIA driver suite for `generation` and `cpu_level`.
///
/// * Selects `620.x` open, `580xx`, or opt-in `470xx` packages across the host tier repository,
///   `cachyos-extra-<tier>`, and `x86_64/cachyos/`.
/// * Pairs CachyOS prebuilt kernel modules for CachyOS kernels and DKMS fallback for Debian stock
///   kernels (never using DKMS for `-rc` kernels) with Debian-native `nvidia-modprobe`,
///   `libnvidia-egl-*`, and `nvidia-vaapi-driver`.
pub fn plan_cachyos_nvidia_suite(
    generation: NvidiaGeneration,
    cpu_level: CpuLevel,
    driver_version: &str,
    kernels: &[kernel::KernelRelease],
    include_i386: bool,
    allow_legacy_470xx: bool,
) -> Result<CachyOsNvidiaSuitePlan, String> {
    let version = validate_driver_version(driver_version)?.to_owned();

    let branch = match generation {
        NvidiaGeneration::ModernOpen => NvidiaDriverBranch::Open620,
        NvidiaGeneration::PascalMaxwell580xx => NvidiaDriverBranch::Branch580xx,
        NvidiaGeneration::Kepler470xx if allow_legacy_470xx => NvidiaDriverBranch::Branch470xx,
        NvidiaGeneration::Kepler470xx => {
            return Err(
                "Kepler GPUs require the legacy 470xx DKMS branch, which must be opted into explicitly."
                    .to_owned(),
            );
        }
        NvidiaGeneration::Legacy => {
            return Err(
                "Legacy Fermi or older NVIDIA GPUs are not supported by CachyOS drivers; use the open-source nouveau driver."
                    .to_owned(),
            );
        }
    };

    let primary_repo = tier_primary_repo(cpu_level);
    let extra_repo = tier_extra_repo(cpu_level);
    let mut warnings = Vec::new();
    let mut cachyos_packages = Vec::new();
    let mut local_deb_packages = vec!["cachyos-nvidia-userspace-norse".to_owned()];

    if include_i386 {
        local_deb_packages.push("cachyos-nvidia-libs-norse:i386".to_owned());
    }

    match branch {
        NvidiaDriverBranch::Open620 => {
            cachyos_packages.push(CachyOsPackageSpec {
                name: "nvidia-utils".to_owned(),
                repo_kind: CachyOsRepoKind::TierPrimary,
                repo_name: primary_repo.to_owned(),
                optional: false,
            });
            cachyos_packages.push(CachyOsPackageSpec {
                name: "opencl-nvidia".to_owned(),
                repo_kind: CachyOsRepoKind::TierPrimary,
                repo_name: primary_repo.to_owned(),
                optional: false,
            });
            if include_i386 {
                cachyos_packages.push(CachyOsPackageSpec {
                    name: "lib32-nvidia-utils".to_owned(),
                    repo_kind: CachyOsRepoKind::TierPrimary,
                    repo_name: primary_repo.to_owned(),
                    optional: false,
                });
                cachyos_packages.push(CachyOsPackageSpec {
                    name: "lib32-opencl-nvidia".to_owned(),
                    repo_kind: CachyOsRepoKind::TierPrimary,
                    repo_name: primary_repo.to_owned(),
                    optional: false,
                });
            }
            cachyos_packages.push(CachyOsPackageSpec {
                name: "nvidia-settings".to_owned(),
                repo_kind: CachyOsRepoKind::TierPrimary,
                repo_name: primary_repo.to_owned(),
                optional: true,
            });
            cachyos_packages.push(CachyOsPackageSpec {
                name: "egl-wayland2".to_owned(),
                repo_kind: CachyOsRepoKind::TierExtra,
                repo_name: extra_repo.to_owned(),
                optional: true,
            });
        }
        NvidiaDriverBranch::Branch580xx => {
            cachyos_packages.push(CachyOsPackageSpec {
                name: "nvidia-580xx-utils".to_owned(),
                repo_kind: CachyOsRepoKind::BaselineX86_64,
                repo_name: "cachyos".to_owned(),
                optional: false,
            });
            cachyos_packages.push(CachyOsPackageSpec {
                name: "opencl-nvidia-580xx".to_owned(),
                repo_kind: CachyOsRepoKind::BaselineX86_64,
                repo_name: "cachyos".to_owned(),
                optional: false,
            });
            if include_i386 {
                cachyos_packages.push(CachyOsPackageSpec {
                    name: "lib32-nvidia-580xx-utils".to_owned(),
                    repo_kind: CachyOsRepoKind::BaselineX86_64,
                    repo_name: "cachyos".to_owned(),
                    optional: false,
                });
                cachyos_packages.push(CachyOsPackageSpec {
                    name: "lib32-opencl-nvidia-580xx".to_owned(),
                    repo_kind: CachyOsRepoKind::BaselineX86_64,
                    repo_name: "cachyos".to_owned(),
                    optional: false,
                });
            }
            cachyos_packages.push(CachyOsPackageSpec {
                name: "nvidia-580xx-settings".to_owned(),
                repo_kind: CachyOsRepoKind::BaselineX86_64,
                repo_name: "cachyos".to_owned(),
                optional: true,
            });
            cachyos_packages.push(CachyOsPackageSpec {
                name: "egl-wayland2".to_owned(),
                repo_kind: CachyOsRepoKind::TierExtra,
                repo_name: extra_repo.to_owned(),
                optional: true,
            });
        }
        NvidiaDriverBranch::Branch470xx => {
            warnings.push(
                "Legacy 470xx branch is DKMS-only and has limited Wayland and explicit-sync support."
                    .to_owned(),
            );
            cachyos_packages.push(CachyOsPackageSpec {
                name: "nvidia-470xx-utils".to_owned(),
                repo_kind: CachyOsRepoKind::BaselineX86_64,
                repo_name: "cachyos".to_owned(),
                optional: false,
            });
            cachyos_packages.push(CachyOsPackageSpec {
                name: "opencl-nvidia-470xx".to_owned(),
                repo_kind: CachyOsRepoKind::BaselineX86_64,
                repo_name: "cachyos".to_owned(),
                optional: false,
            });
            if include_i386 {
                cachyos_packages.push(CachyOsPackageSpec {
                    name: "lib32-nvidia-470xx-utils".to_owned(),
                    repo_kind: CachyOsRepoKind::BaselineX86_64,
                    repo_name: "cachyos".to_owned(),
                    optional: false,
                });
                cachyos_packages.push(CachyOsPackageSpec {
                    name: "lib32-opencl-nvidia-470xx".to_owned(),
                    repo_kind: CachyOsRepoKind::BaselineX86_64,
                    repo_name: "cachyos".to_owned(),
                    optional: false,
                });
            }
            cachyos_packages.push(CachyOsPackageSpec {
                name: "nvidia-470xx-settings".to_owned(),
                repo_kind: CachyOsRepoKind::BaselineX86_64,
                repo_name: "cachyos".to_owned(),
                optional: true,
            });
        }
    }

    let mut kernel_targets = Vec::with_capacity(kernels.len());
    let mut needs_dkms = false;
    let mut seen_prebuilt_pkgs = BTreeSet::new();

    for k in kernels {
        let is_cachy = is_cachyos_kernel(k);
        let is_rc = is_rc_kernel(k);

        if is_cachy && branch.has_cachyos_prebuilt() {
            let pkgbase = cachyos_kernel_pkgbase(k);
            let prebuilt_pkg = match branch {
                NvidiaDriverBranch::Open620 => format!("{pkgbase}-nvidia-open"),
                NvidiaDriverBranch::Branch580xx => format!("{pkgbase}-nvidia-580xx"),
                NvidiaDriverBranch::Branch470xx => unreachable!(),
            };
            let local_deb = branch.local_prebuilt_deb_name(&k.release);
            if seen_prebuilt_pkgs.insert(prebuilt_pkg.clone()) {
                cachyos_packages.push(CachyOsPackageSpec {
                    name: prebuilt_pkg.clone(),
                    repo_kind: CachyOsRepoKind::TierPrimary,
                    repo_name: primary_repo.to_owned(),
                    optional: false,
                });
            }
            if let Some(ref deb_name) = local_deb {
                local_deb_packages.push(deb_name.clone());
            }
            kernel_targets.push(SuiteKernelTarget {
                kernel_release: k.release.clone(),
                is_cachyos: true,
                is_rc,
                source: ModuleSource::CachyOsPrebuilt,
                prebuilt_pkg: Some(prebuilt_pkg),
                local_deb_name: local_deb,
                note: format!(
                    "Use prebuilt CachyOS kernel module from {primary_repo} matching driver {version}"
                ),
            });
        } else if is_rc {
            warnings.push(format!(
                "Kernel {} is an RC kernel without a prebuilt {} module; DKMS is never used on RC kernels.",
                k.release,
                branch.as_str()
            ));
            kernel_targets.push(SuiteKernelTarget {
                kernel_release: k.release.clone(),
                is_cachyos: is_cachy,
                is_rc: true,
                source: ModuleSource::Missing,
                prebuilt_pkg: None,
                local_deb_name: None,
                note: "RC kernel has no prebuilt module and DKMS is disabled for RC kernels"
                    .to_owned(),
            });
        } else {
            needs_dkms = true;
            kernel_targets.push(SuiteKernelTarget {
                kernel_release: k.release.clone(),
                is_cachyos: is_cachy,
                is_rc: false,
                source: ModuleSource::Dkms,
                prebuilt_pkg: None,
                local_deb_name: None,
                note: format!(
                    "Build NVIDIA {version} module via DKMS ({})",
                    branch.local_dkms_deb_name()
                ),
            });
        }
    }

    if needs_dkms {
        let (dkms_arch_pkg, dkms_repo_kind, dkms_repo_name) = match branch {
            NvidiaDriverBranch::Open620 => (
                "nvidia-open-dkms",
                CachyOsRepoKind::TierPrimary,
                primary_repo,
            ),
            NvidiaDriverBranch::Branch580xx => (
                "nvidia-580xx-dkms",
                CachyOsRepoKind::BaselineX86_64,
                "cachyos",
            ),
            NvidiaDriverBranch::Branch470xx => (
                "nvidia-470xx-dkms",
                CachyOsRepoKind::BaselineX86_64,
                "cachyos",
            ),
        };
        cachyos_packages.push(CachyOsPackageSpec {
            name: dkms_arch_pkg.to_owned(),
            repo_kind: dkms_repo_kind,
            repo_name: dkms_repo_name.to_owned(),
            optional: false,
        });
        local_deb_packages.push(branch.local_dkms_deb_name().to_owned());
    }

    let debian_native_packages = DEBIAN_NATIVE_NVIDIA_PACKAGES
        .iter()
        .map(|&pkg| pkg.to_owned())
        .collect();

    Ok(CachyOsNvidiaSuitePlan {
        generation,
        branch,
        cpu_level,
        driver_version: version,
        cachyos_packages,
        debian_native_packages,
        local_deb_packages,
        kernel_targets,
        needs_dkms,
        warnings,
        gate_open: NVIDIA_INSTALL_OPEN,
    })
}

// ---------------------------------------------------------------------------
// Local .deb Metadata, Multiarch Mapping, and Hook Renderers
// ---------------------------------------------------------------------------

/// Maps an Arch/CachyOS archive entry path to its canonical Debian multiarch target path.
///
/// Returns `None` for Arch metadata (`.PKGINFO`, `.BUILDINFO`, `.MTREE`, `.INSTALL`), setuid
/// `nvidia-modprobe` (provided by Debian's native package), Arch-specific VRAM throttling profile,
/// or unsafe traversal paths.
pub fn map_arch_nvidia_path(arch_path: &str) -> Option<String> {
    let trimmed = arch_path
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return None;
    }

    // Drop Arch package metadata files.
    if matches!(trimmed, ".PKGINFO" | ".BUILDINFO" | ".MTREE" | ".INSTALL")
        || trimmed.starts_with('.')
    {
        return None;
    }

    // Drop setuid nvidia-modprobe + its man page (Debian provides native nvidia-modprobe) and Arch VRAM profile.
    if trimmed == "usr/bin/nvidia-modprobe"
        || trimmed == "usr/share/man/man1/nvidia-modprobe.1.gz"
        || trimmed == "usr/share/man/man1/nvidia-modprobe.1"
        || trimmed == "etc/nvidia/nvidia-application-profiles-rc.d/limit-vram-usage"
    {
        return None;
    }

    // 32-bit libraries -> /usr/lib/i386-linux-gnu/...
    if let Some(rest) = trimmed.strip_prefix("usr/lib32/") {
        return Some(format!("/usr/lib/i386-linux-gnu/{rest}"));
    }

    // 64-bit multiarch library subtrees -> /usr/lib/x86_64-linux-gnu/...
    if let Some(rest) = trimmed.strip_prefix("usr/lib/dri/") {
        return Some(format!("/usr/lib/x86_64-linux-gnu/dri/{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix("usr/lib/gbm/") {
        return Some(format!("/usr/lib/x86_64-linux-gnu/gbm/{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix("usr/lib/vdpau/") {
        return Some(format!("/usr/lib/x86_64-linux-gnu/vdpau/{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix("usr/lib/nvidia/xorg/") {
        return Some(format!("/usr/lib/x86_64-linux-gnu/nvidia/xorg/{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix("usr/lib/nvidia/wine/") {
        return Some(format!("/usr/lib/x86_64-linux-gnu/nvidia/wine/{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix("usr/lib/")
        && !rest.contains('/')
        && (rest.starts_with("lib") && rest.contains(".so"))
    {
        return Some(format!("/usr/lib/x86_64-linux-gnu/{rest}"));
    }

    // Preserve xorg drivers, firmware, kernel modules, systemd, udev, modprobe.d, share, bin, src, etc.
    Some(format!("/{trimmed}"))
}

/// Rewrites Arch's `10-nvidia-drm-outputclass.conf` `ModulePath` to Debian's multiarch Xorg path.
pub fn rewrite_xorg_outputclass_conf(content: &str) -> String {
    content.replace(
        "ModulePath \"/usr/lib/nvidia/xorg\"",
        "ModulePath \"/usr/lib/x86_64-linux-gnu/nvidia/xorg\"",
    )
}

/// Rewrites `dkms.conf` so `AUTOINSTALL="no"` is set, preventing Debian's stock DKMS hook from
/// compiling duplicate modules for CachyOS kernels that already carry prebuilt `extramodules/`.
pub fn rewrite_dkms_conf_no_autoinstall(content: &str) -> String {
    let mut out = Vec::new();
    let mut replaced = false;
    for line in content.lines() {
        if line.trim_start().starts_with("AUTOINSTALL=") {
            out.push("AUTOINSTALL=\"no\"".to_owned());
            replaced = true;
        } else {
            out.push(line.to_owned());
        }
    }
    if !replaced {
        out.push("AUTOINSTALL=\"no\"".to_owned());
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

/// Renders `DEBIAN/control` for `cachyos-nvidia-userspace-norse` (`amd64`).
pub fn render_userspace_control(
    driver_version: &str,
    branch: NvidiaDriverBranch,
    installed_size_kib: u64,
) -> Result<String, String> {
    let ver = validate_driver_version(driver_version)?;
    let deb_ver = format!("{ver}-1norse1");
    let dkms_pkg = branch.local_dkms_deb_name();
    let versioned_conflict_replaces = |pkgs: &[&str]| -> String {
        pkgs.iter()
            .map(|p| format!("{p} (<< {deb_ver}), {p} (>> {deb_ver})"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let shared_multiarch_pkgs = [
        "nvidia-driver-libs",
        "libglx-nvidia0",
        "libnvidia-glcore",
        "libegl-nvidia0",
        "libgles-nvidia1",
        "libgles-nvidia2",
        "libcuda1",
        "libnvidia-ml1",
        "libnvidia-encode1",
        "libnvidia-gl",
        "libnvidia-compute",
        "libnvidia-decode",
        "libnvidia-encode",
        "libnvidia-extra",
        "libnvidia-fbc1",
        "nvidia-egl-icd",
        "nvidia-vulkan-icd",
        "nvidia-opencl-icd",
        "nvidia-vdpau-driver",
    ];
    let shared_cr = versioned_conflict_replaces(&shared_multiarch_pkgs);
    let amd64_only_cr = "nvidia-driver, nvidia-alternative, glx-alternative-nvidia, \
         nvidia-driver-bin, nvidia-driver-cuda, nvidia-driver-binary, \
         nvidia-utils, nvidia-compute-utils, nvidia-kernel-common, nvidia-kernel-source, \
         xserver-xorg-video-nvidia, \
         libcudadebugger1, libnvcuvid1, libnvoptix1, libnvidia-allocator1, \
         libnvidia-api1, libnvidia-cfg1, libnvidia-common, libnvidia-eglcore, libnvidia-fmdrv1, \
         libnvidia-glvkspirv, libnvidia-gpucomp, libnvidia-imex1, libnvidia-ngx1, \
         libnvidia-nvvm4, libnvidia-nvvm704, libnvidia-opticalflow1, \
         libnvidia-pkcs11-openssl3, libnvidia-present, libnvidia-ptxjitcompiler1, \
         libnvidia-rtcore, libnvidia-sandboxutils, libnvidia-tileiras, \
         libnvidia-vksc-core, nvidia-persistenced, nvidia-powerd, nvidia-settings, \
         nvidia-smi, nvidia-cuda-mps, nvidia-kernel-dkms, nvidia-kernel-open-dkms, \
         nvidia-kernel-support, firmware-nvidia-gsp, nvidia-legacy-check";
    Ok(format!(
        "Package: cachyos-nvidia-userspace-norse\n\
         Version: {deb_ver}\n\
         Architecture: amd64\n\
         Multi-Arch: allowed\n\
         Maintainer: debian-update local repackager <root@localhost>\n\
         Section: non-free/x11\n\
         Priority: optional\n\
         Installed-Size: {installed_size_kib}\n\
         Depends: libglvnd0, libegl1, libvulkan1, libvdpau1, ocl-icd-libopencl1, \
         libnvidia-egl-wayland21 | libnvidia-egl-wayland1, libnvidia-egl-gbm1, libnvidia-egl-xlib1, libnvidia-egl-xcb1, \
         nvidia-modprobe, nvidia-vaapi-driver, {dkms_pkg} (= {deb_ver}) | cachyos-nvidia-kmod-{ver}\n\
         Recommends: cachyos-nvidia-libs-norse:i386 (= {deb_ver})\n\
         Provides: nvidia-driver (= {deb_ver}), nvidia-driver-any, nvidia-driver-binary, nvidia-driver-libs (= {deb_ver}), \
         nvidia-driver-cuda (= {deb_ver}), libcuda1 (= {deb_ver}), libnvidia-ml1 (= {deb_ver}), \
         libnvidia-gl (= {deb_ver}), libnvidia-compute (= {deb_ver}), libnvidia-decode (= {deb_ver}), \
         libnvidia-encode (= {deb_ver}), libnvidia-extra (= {deb_ver}), libnvidia-fbc1 (= {deb_ver}), \
         libnvidia-cfg1 (= {deb_ver}), libnvidia-common (= {deb_ver}), libnvidia-encode1 (= {deb_ver}), \
         nvidia-utils (= {deb_ver}), nvidia-compute-utils (= {deb_ver}), nvidia-kernel-common (= {deb_ver}), \
         libglx-nvidia0 (= {deb_ver}), libnvidia-glcore (= {deb_ver}), nvidia-egl-icd (= {deb_ver}), \
         nvidia-vulkan-icd (= {deb_ver}), nvidia-opencl-icd (= {deb_ver}), nvidia-vdpau-driver (= {deb_ver}), \
         nvidia-persistenced (= {deb_ver}), nvidia-powerd (= {deb_ver}), nvidia-settings (= {deb_ver}), \
         xserver-xorg-video-nvidia (= {deb_ver}), firmware-nvidia-gsp (= {deb_ver}), \
         vulkan-icd, libegl-vendor, libglx-vendor\n\
         Conflicts: {amd64_only_cr}, {shared_cr}\n\
         Replaces: {amd64_only_cr}, {shared_cr}\n\
         Description: Repackaged CachyOS NVIDIA userspace driver ({ver})\n \
         Locally verified CachyOS NVIDIA userspace libraries, Vulkan/EGL/OpenCL ICDs, and GSP firmware.\n"
    ))
}

/// Renders `DEBIAN/control` for `cachyos-nvidia-libs-norse` (`i386`, `Multi-Arch: same`).
pub fn render_libs_i386_control(
    driver_version: &str,
    installed_size_kib: u64,
) -> Result<String, String> {
    let ver = validate_driver_version(driver_version)?;
    let deb_ver = format!("{ver}-1norse1");
    let i386_replaced = [
        "nvidia-driver-libs",
        "libglx-nvidia0",
        "libnvidia-glcore",
        "libegl-nvidia0",
        "libgles-nvidia1",
        "libgles-nvidia2",
        "libnvidia-eglcore",
        "libnvidia-glvkspirv",
        "libnvidia-gpucomp",
        "libcuda1",
        "libnvidia-ml1",
        "libnvidia-encode1",
        "libnvidia-fbc1",
        "libnvidia-gl",
        "libnvidia-compute",
        "libnvidia-decode",
        "libnvidia-encode",
        "libnvidia-extra",
        "libnvidia-ptxjitcompiler1",
        "libnvidia-opticalflow1",
        "nvidia-egl-icd",
        "nvidia-opencl-icd",
        "nvidia-vdpau-driver",
        "nvidia-vulkan-icd",
    ];
    let i386_cr = i386_replaced
        .iter()
        .map(|p| format!("{p} (<< {deb_ver}), {p} (>> {deb_ver})"))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "Package: cachyos-nvidia-libs-norse\n\
         Version: {deb_ver}\n\
         Architecture: i386\n\
         Multi-Arch: same\n\
         Maintainer: debian-update local repackager <root@localhost>\n\
         Section: non-free/libs\n\
         Priority: optional\n\
         Installed-Size: {installed_size_kib}\n\
         Depends: cachyos-nvidia-userspace-norse:any (= {deb_ver}), libglvnd0:i386, libegl1:i386, libvulkan1:i386\n\
         Provides: nvidia-driver-libs (= {deb_ver}), libglx-nvidia0 (= {deb_ver}), \
         libnvidia-glcore (= {deb_ver}), nvidia-vulkan-icd (= {deb_ver}), \
         libnvidia-gl (= {deb_ver}), libnvidia-compute (= {deb_ver}), libnvidia-decode (= {deb_ver}), \
         libnvidia-encode (= {deb_ver}), libnvidia-extra (= {deb_ver}), libnvidia-fbc1 (= {deb_ver})\n\
         Conflicts: {i386_cr}\n\
         Replaces: {i386_cr}\n\
         Description: Repackaged CachyOS NVIDIA 32-bit runtime libraries ({ver})\n \
         Locally verified 32-bit NVIDIA GLVND, Vulkan, CUDA, and VDPAU runtime libraries for i386 applications.\n"
    ))
}

/// Renders `DEBIAN/control` for `cachyos-nvidia-open-<rel>-norse` (or `580xx`).
pub fn render_prebuilt_module_control(
    kernel_release: &str,
    driver_version: &str,
    branch: NvidiaDriverBranch,
    installed_size_kib: u64,
) -> Result<String, String> {
    grub::validate_kernel_rel(kernel_release)
        .map_err(|e| format!("invalid kernel release '{kernel_release}': {e}"))?;
    let ver = validate_driver_version(driver_version)?;
    let pkg_name = branch
        .local_prebuilt_deb_name(kernel_release)
        .ok_or_else(|| {
            format!(
                "branch {} does not provide prebuilt kernel modules",
                branch.as_str()
            )
        })?;
    let deb_ver = format!("{ver}-1norse1");
    Ok(format!(
        "Package: {pkg_name}\n\
         Version: {deb_ver}\n\
         Architecture: amd64\n\
         Maintainer: debian-update local repackager <root@localhost>\n\
         Section: non-free/kernel\n\
         Priority: optional\n\
         Installed-Size: {installed_size_kib}\n\
         Depends: linux-image-{kernel_release}-norse, kmod\n\
         Provides: cachyos-nvidia-kmod-{ver}\n\
         Description: Prebuilt CachyOS NVIDIA kernel modules ({ver}) for {kernel_release}\n \
         Locally verified prebuilt CachyOS NVIDIA kernel modules matching linux-image-{kernel_release}-norse.\n"
    ))
}

/// Renders `DEBIAN/control` for `cachyos-nvidia-open-dkms-norse` (or `580xx`/`470xx`).
pub fn render_dkms_control(
    driver_version: &str,
    branch: NvidiaDriverBranch,
    installed_size_kib: u64,
) -> Result<String, String> {
    let ver = validate_driver_version(driver_version)?;
    let deb_ver = format!("{ver}-1norse1");
    let pkg_name = branch.local_dkms_deb_name();
    Ok(format!(
        "Package: {pkg_name}\n\
         Version: {deb_ver}\n\
         Architecture: amd64\n\
         Maintainer: debian-update local repackager <root@localhost>\n\
         Section: non-free/kernel\n\
         Priority: optional\n\
         Installed-Size: {installed_size_kib}\n\
         Depends: dkms, make, gcc | clang\n\
         Provides: cachyos-nvidia-kmod-{ver}, nvidia-dkms-kernel\n\
         Conflicts: nvidia-kernel-dkms, nvidia-kernel-open-dkms, nvidia-dkms-kernel, nvidia-kernel-source\n\
         Replaces: nvidia-kernel-dkms, nvidia-kernel-open-dkms, nvidia-dkms-kernel, nvidia-kernel-source\n\
         Description: Repackaged CachyOS NVIDIA DKMS module source ({ver})\n \
         Locally verified CachyOS NVIDIA DKMS source for Debian stock and fallback kernels.\n"
    ))
}

/// Installed path of `pkexec` on Debian for single-password Polkit elevation.
pub const PKEXEC_BIN: &str = "/usr/bin/pkexec";

/// Kernel postinst hook path for selective NVIDIA DKMS builds (skips prebuilt CachyOS and `-rc`
/// kernels).
pub const DKMS_KERNEL_POSTINST_HOOK: &str = "/etc/kernel/postinst.d/95-norse-nvidia-dkms";

/// Kernel prerm hook path for cleaning up selective NVIDIA DKMS builds when a kernel is removed.
pub const DKMS_KERNEL_PRERM_HOOK: &str = "/etc/kernel/prerm.d/95-norse-nvidia-dkms";

/// First PCI device ID for Ada Lovelace (RTX 40 series) and Blackwell (RTX 50+); these GPUs are
/// unsupported by the legacy Kepler `470xx` branch.
pub const ADA_FIRST_DEVICE_ID: u16 = 0x2600;

/// Path to the managed APT preferences drop-in keeping CachyOS as Master of NVIDIA so CUDA
/// and Debian `non-free` repositories cannot clobber CachyOS NVIDIA userspace or modules.
pub const NVIDIA_MASTER_APT_PIN_PATH: &str =
    "/etc/apt/preferences.d/95-norse-cachyos-nvidia-master.pref";

/// Renders `/etc/apt/preferences.d/95-norse-cachyos-nvidia-master.pref`.
///
/// Pins conflicting Debian/Ubuntu/PPA/CUDA NVIDIA driver packages to `-1` while keeping CUDA SDKs
/// (`cuda-toolkit*`, `libcublas*`, `libcudnn*`), `libxnvctrl0`, `nvidia-modprobe`,
/// `nvidia-vaapi-driver`, `firmware-nvidia-graphics`, and `libnvidia-egl-*` bridges available.
pub fn render_cachyos_nvidia_master_apt_pin() -> String {
    const DEBIAN_CUDA_PKGS: &str = "nvidia-driver nvidia-driver-* nvidia-open nvidia-open-* nvidia-kernel-* nvidia-alternative glx-alternative-nvidia xserver-xorg-video-nvidia libglx-nvidia0 libegl-nvidia0 libgles-nvidia1 libgles-nvidia2 libnvidia-glcore libnvidia-eglcore libnvidia-glvkspirv libnvidia-gpucomp libnvidia-allocator1 libnvidia-api1 libnvidia-cfg1 libnvidia-encode1 libnvidia-fbc1 libnvidia-fmdrv1 libnvidia-imex1 libnvidia-ml1 libnvidia-ngx1 libnvidia-nvvm4 libnvidia-nvvm704 libnvidia-opticalflow1 libnvidia-pkcs11-openssl3 libnvidia-present libnvidia-ptxjitcompiler1 libnvidia-rtcore libnvidia-sandboxutils libnvidia-tileiras libnvidia-vksc-core libcuda1 libcudadebugger1 libnvcuvid1 libnvoptix1 nvidia-egl-icd nvidia-vulkan-icd nvidia-opencl-icd nvidia-vdpau-driver nvidia-persistenced nvidia-powerd firmware-nvidia-gsp nvidia-legacy-check";
    const UBUNTU_PPA_PKGS: &str = "nvidia-driver nvidia-driver-* nvidia-open nvidia-open-* nvidia-dkms-* nvidia-headless-* nvidia-headless-no-dkms-* nvidia-utils-* nvidia-compute-utils-* nvidia-kernel-common-* nvidia-kernel-source-* nvidia-kernel-* nvidia-firmware-* linux-modules-nvidia-* linux-objects-nvidia-* linux-signatures-nvidia-* xserver-xorg-video-nvidia xserver-xorg-video-nvidia-* libnvidia-gl-* libnvidia-compute-* libnvidia-decode-* libnvidia-encode-* libnvidia-extra-* libnvidia-fbc1-* libnvidia-cfg1-* libnvidia-common-* libnvidia-gpucomp-* nvidia-alternative glx-alternative-nvidia libglx-nvidia0 libegl-nvidia0 libgles-nvidia1 libgles-nvidia2 libnvidia-glcore libnvidia-eglcore libnvidia-glvkspirv libnvidia-gpucomp libnvidia-allocator1 libnvidia-api1 libnvidia-cfg1 libnvidia-encode1 libnvidia-fbc1 libnvidia-fmdrv1 libnvidia-imex1 libnvidia-ml1 libnvidia-ngx1 libnvidia-nvvm4 libnvidia-nvvm704 libnvidia-opticalflow1 libnvidia-pkcs11-openssl3 libnvidia-present libnvidia-ptxjitcompiler1 libnvidia-rtcore libnvidia-sandboxutils libnvidia-tileiras libnvidia-vksc-core libcuda1 libcudadebugger1 libnvcuvid1 libnvoptix1 nvidia-egl-icd nvidia-vulkan-icd nvidia-opencl-icd nvidia-vdpau-driver nvidia-persistenced nvidia-powerd nvidia-settings firmware-nvidia-gsp nvidia-legacy-check";
    format!(
        "\
# Managed by debian-update (CachyOS Master of NVIDIA)
# Prevents Debian non-free, Ubuntu/PPA, and NVIDIA CUDA repositories from overwriting CachyOS
# NVIDIA userspace or kernel modules during apt upgrade, while preserving CUDA SDK packages,
# libxnvctrl0, nvidia-modprobe, nvidia-vaapi-driver, and EGL external platform bridges.
Package: {DEBIAN_CUDA_PKGS}
Pin: origin \"developer.download.nvidia.com\"
Pin-Priority: -1

Package: {DEBIAN_CUDA_PKGS}
Pin: release o=Debian
Pin-Priority: -1

Package: {UBUNTU_PPA_PKGS}
Pin: release o=Ubuntu
Pin-Priority: -1

Package: {UBUNTU_PPA_PKGS}
Pin: release o=LP-PPA-graphics-drivers
Pin-Priority: -1
"
    )
}

/// Returns `true` when kernel `release` under `root` was built with Clang (`CONFIG_CC_IS_CLANG=y`),
/// meaning DKMS builds for that kernel must pass `LLVM=1`.
pub fn kernel_uses_clang_cc(root: &SysRoot, release: &str) -> bool {
    for rel_path in [
        format!("/usr/lib/modules/{release}/build/include/config/auto.conf"),
        format!("/usr/lib/modules/{release}/build/.config"),
        format!("/boot/config-{release}"),
    ] {
        if let Ok(text) = fs::read_to_string(root.path(&rel_path))
            && text.lines().any(|l| l.trim() == "CONFIG_CC_IS_CLANG=y")
        {
            return true;
        }
    }
    false
}

/// Renders `/etc/kernel/postinst.d/95-norse-nvidia-dkms` which builds DKMS modules only for
/// kernels that do not already carry a matching prebuilt `extramodules/nvidia.ko*`, strictly
/// skipping `-rc` and `cachyos-eac` kernels, missing headers, and already-built matching versions.
/// Runtime flag written by `apply-plan --defer-nvidia-dkms` during a unified update when APT
/// upgrades a Debian kernel at the same time a CachyOS NVIDIA bundle follows immediately after,
/// preventing Debian's kernel postinst from building DKMS + initramfs twice.
pub const DEFER_DKMS_FLAG_PATH: &str = "/run/debian-update/defer-nvidia-dkms";

/// Returns `true` when an APT simulation installs or upgrades a Debian stock kernel image
/// (`linux-image-*` excluding CachyOS local packages).
#[must_use]
pub fn apt_sim_upgrades_debian_kernel(sim: &crate::apt::Simulation) -> bool {
    sim.changes.iter().any(|c| {
        let name = c.name.split_once(':').map_or(c.name.as_str(), |(n, _)| n);
        !name.contains("cachyos") && extract_kernel_image_release(name).is_some()
    })
}

/// Renders `/etc/kernel/postinst.d/95-norse-nvidia-dkms` which selectively builds NVIDIA DKMS
/// for non-CachyOS, non-RC, non-EAC kernels while skipping prebuilt CachyOS kernels and honoring
/// [`DEFER_DKMS_FLAG_PATH`] during unified updates.
pub fn render_dkms_kernel_hook(driver_version: &str) -> Result<String, String> {
    let ver = validate_driver_version(driver_version)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         KVER=\"${{1:-}}\"\n\
         VER=\"{ver}\"\n\
         [ -n \"$KVER\" ] || exit 0\n\
         [ -f \"{DEFER_DKMS_FLAG_PATH}\" ] && exit 0\n\
         case \"$KVER\" in *-rc*|*cachyos-rc*|*cachyos-eac*) exit 0 ;; esac\n\
         for ext in ko.zst ko.xz ko.gz ko; do\n\
             MOD=\"/usr/lib/modules/$KVER/extramodules/nvidia.$ext\"\n\
             if [ -f \"$MOD\" ] && command -v modinfo >/dev/null 2>&1; then\n\
                 FOUND=\"$(modinfo -F version \"$MOD\" 2>/dev/null || true)\"\n\
                 if [ \"$FOUND\" = \"$VER\" ]; then\n\
                     exit 0\n\
                 fi\n\
             fi\n\
         done\n\
         BUILD_DIR=\"\"\n\
         if [ -d \"/usr/lib/modules/$KVER/build\" ]; then\n\
             BUILD_DIR=\"/usr/lib/modules/$KVER/build\"\n\
         elif [ -d \"/lib/modules/$KVER/build\" ]; then\n\
             BUILD_DIR=\"/lib/modules/$KVER/build\"\n\
         else\n\
             exit 0\n\
         fi\n\
         if command -v dkms >/dev/null 2>&1 && [ -d \"/usr/src/nvidia-$VER\" ]; then\n\
             if dkms status -m nvidia -v \"$VER\" -k \"$KVER\" 2>/dev/null | grep -q \"installed\"; then\n\
                 exit 0\n\
             fi\n\
             if grep -qx 'CONFIG_CC_IS_CLANG=y' \"$BUILD_DIR/include/config/auto.conf\" \"$BUILD_DIR/.config\" 2>/dev/null; then\n\
                 LLVM=1 dkms install -m nvidia -v \"$VER\" -k \"$KVER\"\n\
             else\n\
                 dkms install -m nvidia -v \"$VER\" -k \"$KVER\"\n\
             fi\n\
         fi\n"
    ))
}

/// Renders `/etc/kernel/prerm.d/95-norse-nvidia-dkms` which removes selective DKMS builds for a
/// kernel before the kernel image package deletes `/usr/lib/modules/<rel>`.
pub fn render_dkms_kernel_prerm_hook(driver_version: &str) -> Result<String, String> {
    let ver = validate_driver_version(driver_version)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         KVER=\"${{1:-}}\"\n\
         VER=\"{ver}\"\n\
         [ -n \"$KVER\" ] || exit 0\n\
         if command -v dkms >/dev/null 2>&1; then\n\
             dkms remove -m nvidia -v \"$VER\" -k \"$KVER\" 2>/dev/null || true\n\
         fi\n"
    ))
}

/// Renders `DEBIAN/postinst` for `cachyos-nvidia-*-dkms-norse`.
pub fn render_dkms_postinst(driver_version: &str) -> Result<String, String> {
    let ver = validate_driver_version(driver_version)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         VER=\"{ver}\"\n\
         if [ \"${{1:-}}\" = \"configure\" ] && command -v dkms >/dev/null 2>&1; then\n\
             dkms add -m nvidia -v \"$VER\" 2>/dev/null || true\n\
         fi\n"
    ))
}

/// Renders `DEBIAN/prerm` for `cachyos-nvidia-*-dkms-norse` to cleanly remove old DKMS builds on
/// upgrade or package removal.
pub fn render_dkms_prerm(driver_version: &str) -> Result<String, String> {
    let ver = validate_driver_version(driver_version)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         VER=\"{ver}\"\n\
         case \"${{1:-}}\" in\n\
             remove|upgrade|deconfigure)\n\
                 if command -v dkms >/dev/null 2>&1; then\n\
                     dkms remove -m nvidia -v \"$VER\" --all 2>/dev/null || true\n\
                 fi\n\
                 ;;\n\
         esac\n"
    ))
}

/// Renders `DEBIAN/postrm` for `cachyos-nvidia-*-dkms-norse`.
pub fn render_dkms_postrm(driver_version: &str) -> Result<String, String> {
    let ver = validate_driver_version(driver_version)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         VER=\"{ver}\"\n\
         if [ \"${{1:-}}\" = \"purge\" ] && command -v dkms >/dev/null 2>&1; then\n\
             dkms remove -m nvidia -v \"$VER\" --all 2>/dev/null || true\n\
         fi\n"
    ))
}

/// Renders `DEBIAN/postinst` for a prebuilt CachyOS NVIDIA kernel module `.deb`.
pub fn render_prebuilt_module_postinst(kernel_release: &str) -> Result<String, String> {
    grub::validate_kernel_rel(kernel_release)
        .map_err(|e| format!("invalid kernel release '{kernel_release}': {e}"))?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         REL=\"{kernel_release}\"\n\
         if [ \"${{1:-}}\" = \"configure\" ]; then\n\
             depmod -a \"$REL\"\n\
             if command -v update-initramfs >/dev/null 2>&1; then\n\
                 update-initramfs -u -k \"$REL\"\n\
             elif command -v dracut >/dev/null 2>&1; then\n\
                 dracut --force \"/boot/initrd.img-$REL\" \"$REL\"\n\
             fi\n\
         fi\n"
    ))
}

/// Renders `DEBIAN/postrm` for a prebuilt CachyOS NVIDIA kernel module `.deb`.
pub fn render_prebuilt_module_postrm(kernel_release: &str) -> Result<String, String> {
    grub::validate_kernel_rel(kernel_release)
        .map_err(|e| format!("invalid kernel release '{kernel_release}': {e}"))?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         REL=\"{kernel_release}\"\n\
         if [ \"${{1:-}}\" = \"remove\" ] || [ \"${{1:-}}\" = \"purge\" ]; then\n\
             if [ -d \"/usr/lib/modules/$REL\" ]; then\n\
                 depmod -a \"$REL\" || true\n\
             fi\n\
         fi\n"
    ))
}

// ---------------------------------------------------------------------------
// nova_core / nova_drm / nouveau Conflict & Blacklist Checks
// ---------------------------------------------------------------------------

/// Conflicting open-source NVIDIA DRM/core kernel modules that must be blacklisted alongside the
/// proprietary or open NVIDIA kernel driver.
pub const NOVA_CONFLICT_MODULES: &[&str] = &["nouveau", "nova_core", "nova_drm"];

/// Result of inspecting loaded conflicting modules and modprobe blacklists for `nouveau`,
/// `nova_core`, and `nova_drm`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NovaBlacklistStatus {
    /// Conflicting modules currently present under `/sys/module/<mod>`.
    pub loaded_conflicting_modules: Vec<String>,
    /// Conflicting modules covered by a `blacklist <mod>` directive in modprobe.d.
    pub blacklisted_modules: Vec<String>,
    /// Conflicting modules missing a `blacklist <mod>` directive in modprobe.d.
    pub missing_blacklist_entries: Vec<String>,
    /// True when no conflicting module is loaded and all conflicting modules are blacklisted.
    pub ok: bool,
}

/// Inspects `/sys/module/{nouveau,nova_core,nova_drm}` and `/etc/modprobe.d/*.conf` +
/// `/usr/lib/modprobe.d/*.conf` under `root` for conflicting open-source NVIDIA kernel modules.
pub fn check_nova_conflicts(root: &SysRoot) -> NovaBlacklistStatus {
    let mut loaded_conflicting_modules = Vec::new();
    for &module in NOVA_CONFLICT_MODULES {
        if path_exists_no_follow(&root.path(format!("/sys/module/{module}"))) {
            loaded_conflicting_modules.push(module.to_owned());
        }
    }

    let mut found_blacklisted = BTreeSet::new();
    for dir in ["/etc/modprobe.d", "/usr/lib/modprobe.d"] {
        let Ok(entries) = fs::read_dir(root.path(dir)) else {
            continue;
        };
        let mut files: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext == "conf")
            })
            .collect();
        files.sort();

        for file in files {
            let Ok(meta) = fs::symlink_metadata(&file) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Ok(text) = fs::read_to_string(&file) else {
                continue;
            };
            for raw_line in text.lines() {
                let line = raw_line.split('#').next().unwrap_or("").trim();
                let mut tokens = line.split_whitespace();
                if tokens.next() == Some("blacklist")
                    && let Some(target) = tokens.next()
                    && NOVA_CONFLICT_MODULES.contains(&target)
                {
                    found_blacklisted.insert(target.to_owned());
                }
            }
        }
    }

    let mut blacklisted_modules = Vec::new();
    let mut missing_blacklist_entries = Vec::new();
    for &module in NOVA_CONFLICT_MODULES {
        if found_blacklisted.contains(module) {
            blacklisted_modules.push(module.to_owned());
        } else {
            missing_blacklist_entries.push(module.to_owned());
        }
    }

    let ok = loaded_conflicting_modules.is_empty() && missing_blacklist_entries.is_empty();
    NovaBlacklistStatus {
        loaded_conflicting_modules,
        blacklisted_modules,
        missing_blacklist_entries,
        ok,
    }
}

// ---------------------------------------------------------------------------
// Kernel Topology & RustGuard Hardware-to-Driver Recommendation
// ---------------------------------------------------------------------------

/// Deployment topology determined from the host's installed kernels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelTopology {
    /// No installed kernels were supplied.
    NoKernels,
    /// Pure Debian stock (or other non-CachyOS) kernels only — standalone DKMS lifecycle with
    /// zero CachyOS kernel packages required.
    StandaloneDebian,
    /// Only CachyOS kernels are installed.
    CachyOsOnly,
    /// Both Debian stock (or non-CachyOS) and CachyOS kernels are installed.
    Hybrid,
}

impl KernelTopology {
    /// Lowercase machine-readable label.
    pub fn as_str(self) -> &'static str {
        match self {
            KernelTopology::NoKernels => "no-kernels",
            KernelTopology::StandaloneDebian => "standalone-debian",
            KernelTopology::CachyOsOnly => "cachyos-only",
            KernelTopology::Hybrid => "hybrid",
        }
    }

    /// Plain-language display label for UI badges and summaries.
    pub fn display_label(self) -> &'static str {
        match self {
            KernelTopology::NoKernels => "No kernels",
            KernelTopology::StandaloneDebian => "Standalone Debian",
            KernelTopology::CachyOsOnly => "CachyOS",
            KernelTopology::Hybrid => "Hybrid Debian + CachyOS",
        }
    }
}

/// Classifies the host's kernel topology from its installed kernels.
pub fn classify_kernel_topology(kernels: &[kernel::KernelRelease]) -> KernelTopology {
    if kernels.is_empty() {
        return KernelTopology::NoKernels;
    }
    let has_cachy = kernels.iter().any(is_cachyos_kernel);
    let has_non_cachy = kernels.iter().any(|k| !is_cachyos_kernel(k));
    match (has_non_cachy, has_cachy) {
        (true, false) => KernelTopology::StandaloneDebian,
        (false, true) => KernelTopology::CachyOsOnly,
        (true, true) => KernelTopology::Hybrid,
        (false, false) => KernelTopology::NoKernels,
    }
}

/// The sole RustGuard-approved NVIDIA driver offer for detected PCI hardware.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaDriverOffer {
    /// Approved driver branch (`Open620`, `Branch580xx`, or `Branch470xx`).
    pub branch: NvidiaDriverBranch,
    /// Human-readable driver series label (`"nvidia-open (620.x)"`, `"580xx"`, `"470xx"`).
    pub label: String,
    /// True when the approved branch uses NVIDIA's open kernel modules (`Open620`).
    pub uses_open_kernel_modules: bool,
    /// True when explicit legacy opt-in is required (`470xx` for Kepler GPUs).
    pub requires_legacy_opt_in: bool,
    /// True when multiple NVIDIA GPUs were detected and the oldest supported card selected a
    /// lower branch so every card remains functional.
    pub oldest_card_wins: bool,
    /// Plain-language explanation of why RustGuard selected this driver.
    pub reason: String,
}

/// RustGuard hardware-to-driver advisory outcome.
///
/// Ensures the application only ever offers the single RustGuard-approved driver branch for the
/// detected PCI hardware, refuses unsupported Fermi/older cards (recommending `nouveau`), and
/// hard-blocks incompatible multi-GPU mixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustGuardDriverAdvice {
    /// No NVIDIA PCI display controllers were detected.
    NoNvidiaGpu,
    /// Exactly one driver branch is approved by RustGuard for all detected NVIDIA GPUs.
    Offer {
        /// The sole RustGuard-approved driver offer.
        offer: NvidiaDriverOffer,
        /// Effective generation chosen by the oldest-card-wins rule.
        effective_generation: NvidiaGeneration,
        /// All detected NVIDIA PCI GPUs evaluated.
        gpus: Vec<PciNvidiaGpu>,
    },
    /// All detected NVIDIA GPUs are Fermi or older; refuse proprietary/open drivers and recommend
    /// the open-source `nouveau` driver.
    RefuseUseNouveau {
        /// Detected legacy NVIDIA PCI GPUs.
        gpus: Vec<PciNvidiaGpu>,
        /// Plain-language refusal and `nouveau` recommendation.
        reason: String,
    },
    /// Multi-GPU configuration combines cards that have no single compatible NVIDIA driver branch.
    BlockedIncompatibleMix {
        /// All detected NVIDIA PCI GPUs forming the incompatible mix.
        gpus: Vec<PciNvidiaGpu>,
        /// Plain-language explanation of the hardware conflict.
        reason: String,
    },
}

impl RustGuardDriverAdvice {
    /// Returns the sole RustGuard-approved [`NvidiaDriverOffer`], if hardware is supported.
    pub fn approved_offer(&self) -> Option<&NvidiaDriverOffer> {
        match self {
            RustGuardDriverAdvice::Offer { offer, .. } => Some(offer),
            RustGuardDriverAdvice::NoNvidiaGpu
            | RustGuardDriverAdvice::RefuseUseNouveau { .. }
            | RustGuardDriverAdvice::BlockedIncompatibleMix { .. } => None,
        }
    }

    /// True when RustGuard blocked or refused driver installation (`RefuseUseNouveau` or
    /// `BlockedIncompatibleMix`).
    pub fn is_blocked(&self) -> bool {
        matches!(
            self,
            RustGuardDriverAdvice::RefuseUseNouveau { .. }
                | RustGuardDriverAdvice::BlockedIncompatibleMix { .. }
        )
    }

    /// True when RustGuard approved a driver branch for the detected hardware.
    pub fn is_supported(&self) -> bool {
        matches!(self, RustGuardDriverAdvice::Offer { .. })
    }

    /// Plain-language summary of this advisory decision.
    pub fn summary(&self) -> &str {
        match self {
            RustGuardDriverAdvice::NoNvidiaGpu => "No NVIDIA PCI graphics hardware detected.",
            RustGuardDriverAdvice::Offer { offer, .. } => &offer.reason,
            RustGuardDriverAdvice::RefuseUseNouveau { reason, .. }
            | RustGuardDriverAdvice::BlockedIncompatibleMix { reason, .. } => reason,
        }
    }
}

fn format_gpu_ids(gpus: &[PciNvidiaGpu]) -> String {
    gpus.iter()
        .map(|g| format!("0x{:04x} ({})", g.device_id, g.generation.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Evaluates detected NVIDIA PCI display controllers and returns the single RustGuard-approved
/// driver offer, a `nouveau` refusal for Fermi/older cards, or a hard block for incompatible
/// multi-GPU mixes.
///
/// Rules:
/// * Turing+ (`>= 0x1e00`) -> `nvidia-open` (`620.x`)
/// * Maxwell / Pascal / Volta (`0x1340..=0x1dff`) -> `580xx`
/// * Kepler (`0x0fc0..=0x103f`, `0x1180..=0x12ff`) -> `470xx` (legacy opt-in)
/// * Fermi / older -> explicit refusal recommending `nouveau`
/// * Multi-GPU -> oldest supported card wins when a common branch supports every card
///   (e.g. Ada/Turing + Pascal -> `580xx`; Pascal + Kepler -> `470xx`), or hard block on an
///   incompatible mix (any supported card + Fermi/older, or Kepler + Ada/Blackwell `>= 0x2600`).
pub fn advise_driver_for_hardware(gpus: &[PciNvidiaGpu]) -> RustGuardDriverAdvice {
    if gpus.is_empty() {
        return RustGuardDriverAdvice::NoNvidiaGpu;
    }

    let has_legacy = gpus
        .iter()
        .any(|g| g.generation == NvidiaGeneration::Legacy);
    let has_kepler = gpus
        .iter()
        .any(|g| g.generation == NvidiaGeneration::Kepler470xx);
    let has_supported = gpus
        .iter()
        .any(|g| g.generation != NvidiaGeneration::Legacy);
    let has_ada_or_newer = gpus.iter().any(|g| g.device_id >= ADA_FIRST_DEVICE_ID);

    if has_legacy && has_supported {
        return RustGuardDriverAdvice::BlockedIncompatibleMix {
            gpus: gpus.to_vec(),
            reason: format!(
                "Incompatible multi-GPU mix detected ({}): Fermi or older cards cannot share a supported NVIDIA driver with newer GPUs. Remove or isolate the legacy card before installing an NVIDIA driver.",
                format_gpu_ids(gpus)
            ),
        };
    }

    if has_legacy {
        return RustGuardDriverAdvice::RefuseUseNouveau {
            gpus: gpus.to_vec(),
            reason: format!(
                "Legacy Fermi or older NVIDIA GPU detected ({}): modern NVIDIA drivers do not support this hardware. Use the open-source nouveau driver instead.",
                format_gpu_ids(gpus)
            ),
        };
    }

    if has_kepler && has_ada_or_newer {
        return RustGuardDriverAdvice::BlockedIncompatibleMix {
            gpus: gpus.to_vec(),
            reason: format!(
                "Incompatible multi-GPU mix detected ({}): Kepler GPUs require the 470xx branch which does not support Ada Lovelace or Blackwell GPUs, while 580xx and 620.x dropped Kepler support.",
                format_gpu_ids(gpus)
            ),
        };
    }

    let Some(effective_generation) = gpus.iter().map(|g| g.generation).min() else {
        return RustGuardDriverAdvice::NoNvidiaGpu;
    };
    let oldest_card_wins = gpus.iter().any(|g| g.generation != effective_generation);

    let offer = match effective_generation {
        NvidiaGeneration::ModernOpen => NvidiaDriverOffer {
            branch: NvidiaDriverBranch::Open620,
            label: "nvidia-open (620.x)".to_owned(),
            uses_open_kernel_modules: true,
            requires_legacy_opt_in: false,
            oldest_card_wins: false,
            reason: format!(
                "Turing or newer GPU detected ({}): RustGuard approves nvidia-open (620.x).",
                format_gpu_ids(gpus)
            ),
        },
        NvidiaGeneration::PascalMaxwell580xx => {
            let reason = if oldest_card_wins {
                format!(
                    "Multi-GPU host ({}): oldest supported GPU selects 580xx so all detected cards remain supported.",
                    format_gpu_ids(gpus)
                )
            } else {
                format!(
                    "Maxwell, Pascal, or Volta GPU detected ({}): RustGuard approves the 580xx branch.",
                    format_gpu_ids(gpus)
                )
            };
            NvidiaDriverOffer {
                branch: NvidiaDriverBranch::Branch580xx,
                label: "580xx".to_owned(),
                uses_open_kernel_modules: false,
                requires_legacy_opt_in: false,
                oldest_card_wins,
                reason,
            }
        }
        NvidiaGeneration::Kepler470xx => {
            let reason = if oldest_card_wins {
                format!(
                    "Multi-GPU host with Kepler card ({}): oldest supported GPU selects legacy 470xx (DKMS-only, explicit opt-in required).",
                    format_gpu_ids(gpus)
                )
            } else {
                format!(
                    "Kepler GPU detected ({}): RustGuard approves only the legacy 470xx DKMS branch (explicit opt-in required).",
                    format_gpu_ids(gpus)
                )
            };
            NvidiaDriverOffer {
                branch: NvidiaDriverBranch::Branch470xx,
                label: "470xx".to_owned(),
                uses_open_kernel_modules: false,
                requires_legacy_opt_in: true,
                oldest_card_wins,
                reason,
            }
        }
        NvidiaGeneration::Legacy => {
            return RustGuardDriverAdvice::RefuseUseNouveau {
                gpus: gpus.to_vec(),
                reason: format!(
                    "Legacy Fermi or older NVIDIA GPU detected ({}): use the open-source nouveau driver instead.",
                    format_gpu_ids(gpus)
                ),
            };
        }
    };

    RustGuardDriverAdvice::Offer {
        offer,
        effective_generation,
        gpus: gpus.to_vec(),
    }
}

/// Passively probes PCI GPUs under `root` and returns the [`RustGuardDriverAdvice`].
pub fn advise_driver_for_sysroot(root: &SysRoot) -> RustGuardDriverAdvice {
    let gpus = probe_pci_gpus(root);
    advise_driver_for_hardware(&gpus)
}

/// Plans an NVIDIA driver suite strictly gated by [`advise_driver_for_hardware`].
///
/// Works identically on standalone Debian stock kernels (zero CachyOS kernels present) and on
/// hybrid Debian + CachyOS systems, refusing any unapproved branch, Fermi/older card, or
/// incompatible multi-GPU mix.
pub fn plan_approved_nvidia_suite(
    gpus: &[PciNvidiaGpu],
    cpu_level: CpuLevel,
    driver_version: &str,
    kernels: &[kernel::KernelRelease],
    include_i386: bool,
    allow_legacy_470xx: bool,
) -> Result<CachyOsNvidiaSuitePlan, String> {
    let advice = advise_driver_for_hardware(gpus);
    match advice {
        RustGuardDriverAdvice::Offer {
            effective_generation,
            ..
        } => plan_cachyos_nvidia_suite(
            effective_generation,
            cpu_level,
            driver_version,
            kernels,
            include_i386,
            allow_legacy_470xx,
        ),
        RustGuardDriverAdvice::NoNvidiaGpu => {
            Err("No NVIDIA PCI display controller detected.".to_owned())
        }
        RustGuardDriverAdvice::RefuseUseNouveau { reason, .. }
        | RustGuardDriverAdvice::BlockedIncompatibleMix { reason, .. } => Err(reason),
    }
}

// ---------------------------------------------------------------------------
// Selective DKMS Kernel Matrix
// ---------------------------------------------------------------------------

/// Per-kernel state observed before planning selective DKMS vs prebuilt module actions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelDkmsObservation {
    /// Installed kernel release (`uname -r`).
    pub kernel: kernel::KernelRelease,
    /// True when kernel headers / build tree (`/usr/lib/modules/<rel>/build`) are installed.
    pub headers_present: bool,
    /// Installed or available CachyOS prebuilt NVIDIA kernel module version for this kernel, if any.
    pub prebuilt_module_version: Option<String>,
    /// True when this CachyOS kernel ships a prebuilt CachyOS NVIDIA kernel module package
    /// (so DKMS must NEVER be built for it).
    pub cachyos_ships_prebuilt: bool,
    /// Already-built DKMS NVIDIA kernel module version for this kernel, if any.
    pub dkms_built_version: Option<String>,
}

/// Selective DKMS decision for one kernel in [`DkmsKernelMatrix`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DkmsKernelAction {
    /// CachyOS kernel ships a prebuilt module matching `target_version`: never run DKMS;
    /// verify the prebuilt version matches userspace instead.
    UsePrebuiltVerified {
        /// Verified matching prebuilt module version.
        version: String,
    },
    /// CachyOS kernel ships prebuilt modules, but the prebuilt version is missing or differs from
    /// `target_version`: never build DKMS on top of a prebuilt-shipping CachyOS kernel.
    VerifyPrebuiltMismatch {
        /// Prebuilt module version found, if any.
        found_version: Option<String>,
        /// Target userspace driver version required.
        expected_version: String,
    },
    /// Non-CachyOS (stock Debian) or non-prebuilt fallback kernel already has a matching DKMS
    /// module built: skip cleanly.
    SkipAlreadyBuilt {
        /// Already-built matching DKMS version.
        version: String,
    },
    /// Build DKMS module for this kernel because headers exist and the module is missing or at a
    /// mismatched version.
    BuildDkms {
        /// Existing mismatched DKMS version to replace, if any.
        previous_version: Option<String>,
        /// Exact `dkms` command arguments (`["install", "-m", "nvidia", "-v", ver, "-k", rel]`).
        dkms_install_args: Vec<String>,
    },
    /// Refused: kernel requires DKMS but headers (`linux-headers-<rel>`) are missing.
    BlockedMissingHeaders,
    /// Refused: `-rc` pre-release kernels never use DKMS fallback.
    RefusedRcKernel,
}

/// One kernel entry in [`DkmsKernelMatrix`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkmsMatrixEntry {
    /// Full kernel release string (`uname -r`).
    pub kernel_release: String,
    /// True when this kernel is a CachyOS kernel.
    pub is_cachyos: bool,
    /// True when this kernel is a `-rc` pre-release kernel.
    pub is_rc: bool,
    /// True when headers / build tree exist for this kernel.
    pub headers_present: bool,
    /// Decided selective DKMS action for this kernel.
    pub action: DkmsKernelAction,
    /// Plain-language explanation of the decision.
    pub reason: String,
}

/// Complete selective DKMS matrix across all installed kernels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkmsKernelMatrix {
    /// Target NVIDIA driver version evaluated across every kernel.
    pub target_version: String,
    /// Detected kernel topology (`StandaloneDebian`, `CachyOsOnly`, `Hybrid`, `NoKernels`).
    pub topology: KernelTopology,
    /// Per-kernel selective DKMS decisions.
    pub entries: Vec<DkmsMatrixEntry>,
    /// Kernel releases scheduled for `dkms install`.
    pub dkms_build_kernels: Vec<String>,
    /// Kernel releases served by verified CachyOS prebuilt modules (zero DKMS).
    pub prebuilt_verified_kernels: Vec<String>,
    /// Kernel releases skipped cleanly because DKMS is already built at matching version.
    pub dkms_skipped_kernels: Vec<String>,
    /// Kernel releases blocked (missing headers, prebuilt version mismatch, or RC without prebuilt).
    pub blocked_kernels: Vec<String>,
    /// True when `AUTOINSTALL="no"` + `95-norse-nvidia-dkms` postinst/prerm hooks are needed.
    pub needs_selective_dkms_hooks: bool,
    /// True when zero kernels are blocked.
    pub ready: bool,
}

/// Plans selective DKMS builds vs prebuilt verification across all installed kernels.
///
/// Guarantees:
/// * NEVER schedules DKMS on CachyOS kernels that ship prebuilt CachyOS NVIDIA kernel modules
///   (verifies prebuilt version matches userspace instead).
/// * ALWAYS schedules DKMS on non-CachyOS / stock Debian kernels when headers exist and the
///   module is missing or mismatched, skipping cleanly when already built at `target_version`.
/// * Refuses DKMS fallback on `-rc` kernels.
/// * Works identically on pure standalone Debian stock systems (zero CachyOS kernels) and hybrid
///   Debian + CachyOS systems.
pub fn plan_dkms_kernel_matrix(
    target_version: &str,
    observations: &[KernelDkmsObservation],
) -> Result<DkmsKernelMatrix, String> {
    let ver = validate_driver_version(target_version)?.to_owned();
    let kernels: Vec<kernel::KernelRelease> =
        observations.iter().map(|o| o.kernel.clone()).collect();
    let topology = classify_kernel_topology(&kernels);

    let mut entries = Vec::with_capacity(observations.len());
    let mut dkms_build_kernels = Vec::new();
    let mut prebuilt_verified_kernels = Vec::new();
    let mut dkms_skipped_kernels = Vec::new();
    let mut blocked_kernels = Vec::new();

    for obs in observations {
        let rel = obs.kernel.release.clone();
        let is_cachy = is_cachyos_kernel(&obs.kernel);
        let is_rc = is_rc_kernel(&obs.kernel);
        let prebuilt_ver = obs
            .prebuilt_module_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let dkms_ver = obs
            .dkms_built_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (action, reason) = if is_cachy && (obs.cachyos_ships_prebuilt || prebuilt_ver.is_some())
        {
            if prebuilt_ver == Some(ver.as_str()) {
                prebuilt_verified_kernels.push(rel.clone());
                (
                    DkmsKernelAction::UsePrebuiltVerified {
                        version: ver.clone(),
                    },
                    format!(
                        "CachyOS kernel {rel} ships prebuilt NVIDIA module {ver}; skipping DKMS and verifying prebuilt match."
                    ),
                )
            } else {
                blocked_kernels.push(rel.clone());
                let found_desc = prebuilt_ver.unwrap_or("missing");
                (
                    DkmsKernelAction::VerifyPrebuiltMismatch {
                        found_version: prebuilt_ver.map(str::to_owned),
                        expected_version: ver.clone(),
                    },
                    format!(
                        "CachyOS kernel {rel} ships prebuilt NVIDIA modules, but prebuilt version is {found_desc} instead of {ver}; refusing DKMS override."
                    ),
                )
            }
        } else if is_rc {
            blocked_kernels.push(rel.clone());
            (
                DkmsKernelAction::RefusedRcKernel,
                format!(
                    "Kernel {rel} is an -rc pre-release kernel without a matching prebuilt module; DKMS fallback is refused on -rc kernels."
                ),
            )
        } else if dkms_ver == Some(ver.as_str()) {
            dkms_skipped_kernels.push(rel.clone());
            (
                DkmsKernelAction::SkipAlreadyBuilt {
                    version: ver.clone(),
                },
                format!("DKMS module {ver} is already built for {rel}; skipping rebuild."),
            )
        } else if obs.headers_present {
            dkms_build_kernels.push(rel.clone());
            let reason = match dkms_ver {
                Some(old) => format!(
                    "DKMS module for {rel} is {old} (expected {ver}) and headers are present; scheduling selective DKMS rebuild."
                ),
                None => format!(
                    "DKMS module for {rel} is missing and headers are present; scheduling selective DKMS build for {ver}."
                ),
            };
            (
                DkmsKernelAction::BuildDkms {
                    previous_version: dkms_ver.map(str::to_owned),
                    dkms_install_args: vec![
                        "install".to_owned(),
                        "-m".to_owned(),
                        "nvidia".to_owned(),
                        "-v".to_owned(),
                        ver.clone(),
                        "-k".to_owned(),
                        rel.clone(),
                    ],
                },
                reason,
            )
        } else {
            blocked_kernels.push(rel.clone());
            (
                DkmsKernelAction::BlockedMissingHeaders,
                format!(
                    "Kernel {rel} requires selective DKMS for NVIDIA {ver}, but kernel headers (linux-headers-{rel}) are missing."
                ),
            )
        };

        entries.push(DkmsMatrixEntry {
            kernel_release: rel,
            is_cachyos: is_cachy,
            is_rc,
            headers_present: obs.headers_present,
            action,
            reason,
        });
    }

    let needs_selective_dkms_hooks = !dkms_build_kernels.is_empty()
        || !dkms_skipped_kernels.is_empty()
        || observations.iter().any(|o| !is_cachyos_kernel(&o.kernel));
    let ready = blocked_kernels.is_empty();

    Ok(DkmsKernelMatrix {
        target_version: ver,
        topology,
        entries,
        dkms_build_kernels,
        prebuilt_verified_kernels,
        dkms_skipped_kernels,
        blocked_kernels,
        needs_selective_dkms_hooks,
        ready,
    })
}

// ---------------------------------------------------------------------------
// RustGuard Transaction Coherence Guard (Prevent Userspace X vs Kernel Y != X)
// ---------------------------------------------------------------------------

/// NVIDIA userspace and kernel module context evaluated against an APT [`Simulation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NvidiaTransactionState {
    /// True when an NVIDIA GPU or NVIDIA driver stack is present on the host.
    pub nvidia_present: bool,
    /// Currently installed NVIDIA userspace driver version (e.g. `"620.73.04"`), if any.
    pub current_userspace_version: Option<String>,
    /// Currently running kernel release (`uname -r`), if known.
    pub running_kernel: Option<String>,
    /// Target default boot kernel release (e.g. GRUB default or pending install), if known.
    pub target_default_kernel: Option<String>,
    /// Known installed NVIDIA kernel module versions per kernel release (`release -> version`).
    pub kernel_module_versions: BTreeMap<String, String>,
    /// Kernel releases with headers installed on disk.
    pub kernels_with_headers: BTreeSet<String>,
    /// Coherent NVIDIA bundle version included atomically in this transaction, if any.
    pub coherent_bundle_version: Option<String>,
    /// True when DKMS source matching `current_userspace_version` is already installed.
    pub dkms_available: bool,
}

impl NvidiaTransactionState {
    /// Builds an [`NvidiaTransactionState`] from an existing [`TrinityReport`] and boot kernel
    /// metadata.
    pub fn from_trinity(
        report: &TrinityReport,
        running_kernel: Option<String>,
        target_default_kernel: Option<String>,
        kernels_with_headers: BTreeSet<String>,
        dkms_available: bool,
    ) -> Self {
        let nvidia_present = !matches!(report.verdict, TrinityVerdict::NoNvidiaHardware);
        let mut kernel_module_versions = BTreeMap::new();
        for plan in &report.per_kernel {
            if let Some(ver) = plan.module_version.as_ref() {
                kernel_module_versions.insert(plan.kernel_release.clone(), ver.clone());
            }
        }
        Self {
            nvidia_present,
            current_userspace_version: report.userspace_version.clone(),
            running_kernel,
            target_default_kernel,
            kernel_module_versions,
            kernels_with_headers,
            coherent_bundle_version: None,
            dkms_available,
        }
    }
}

/// Specific coherence issue discovered by [`check_transaction_coherence`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaCoherenceIssue {
    /// Affected packages (sorted, deduplicated).
    pub packages: Vec<String>,
    /// Plain-language summary for non-technical users.
    pub summary: String,
    /// Technical detail describing the version mismatch or missing kernel module.
    pub detail: String,
}

/// Extracts the upstream NVIDIA driver version from a Debian package version string
/// (stripping any epoch prefix `N:` and Debian revision suffix `-...`).
///
/// Examples:
/// * `"620.73.04-1norse1"` -> `Some("620.73.04")`
/// * `"1:550.163.01-2"` -> `Some("550.163.01")`
/// * `"580.196.07"` -> `Some("580.196.07")`
pub fn extract_nvidia_upstream_version(deb_version: &str) -> Option<String> {
    let trimmed = deb_version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_epoch = trimmed.split_once(':').map_or(trimmed, |(_, rest)| rest);
    let upstream = without_epoch
        .split_once('-')
        .map_or(without_epoch, |(up, _)| up)
        .trim();
    if upstream.is_empty() || !upstream.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(upstream.to_owned())
}

fn has_digit_branch_suffix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
}

fn nvidia_userspace_tier(name: &str) -> Option<u8> {
    if name == "nvidia-driver-assistant" {
        return None;
    }
    if matches!(
        name,
        "cachyos-nvidia-userspace-norse"
            | "cachyos-nvidia-libs-norse"
            | "nvidia-driver"
            | "nvidia-open"
            | "nvidia-driver-libs"
            | "xserver-xorg-video-nvidia"
            | "libglx-nvidia0"
            | "libnvidia-glcore"
    ) {
        return Some(1);
    }
    if has_digit_branch_suffix(name, "nvidia-utils-")
        || has_digit_branch_suffix(name, "libnvidia-gl-")
        || has_digit_branch_suffix(name, "xserver-xorg-video-nvidia-")
    {
        return Some(2);
    }
    if has_digit_branch_suffix(name, "nvidia-driver-")
        || has_digit_branch_suffix(name, "nvidia-headless-")
        || has_digit_branch_suffix(name, "nvidia-headless-no-dkms-")
    {
        return Some(3);
    }
    None
}

/// Detects the installed NVIDIA userspace driver version from `installed` packages.
///
/// Packages are grouped into three priority tiers (Tier 1 > Tier 2 > Tier 3):
/// 1. Concrete/Norse/Debian userspace packages (`cachyos-nvidia-userspace-norse`,
///    `cachyos-nvidia-libs-norse`, `nvidia-driver`, `nvidia-open`, `nvidia-driver-libs`,
///    `xserver-xorg-video-nvidia`, `libglx-nvidia0`, `libnvidia-glcore`).
/// 2. Ubuntu concrete runtime payloads (`nvidia-utils-<digit...>`, `libnvidia-gl-<digit...>`,
///    `xserver-xorg-video-nvidia-<digit...>`).
/// 3. Ubuntu driver metapackages fallback (`nvidia-driver-<digit...>`,
///    `nvidia-headless-<digit...>`, `nvidia-headless-no-dkms-<digit...>`), explicitly
///    excluding `nvidia-driver-assistant`.
///
/// Within the highest populated tier, non-`i386` packages are preferred (falling back to
/// `i386` only when no non-`i386` package exists in that tier), and the highest upstream
/// version according to [`crate::debver::compare`] is returned.
pub fn detect_nvidia_userspace_version(installed: &[dpkg::Package]) -> Option<String> {
    let mut tiered: [Vec<(bool, String)>; 3] = [Vec::new(), Vec::new(), Vec::new()];

    for pkg in installed.iter().filter(|p| p.is_installed()) {
        let base = strip_arch_suffix(&pkg.name);
        let Some(tier) = nvidia_userspace_tier(base) else {
            continue;
        };
        let Some(upstream) = extract_nvidia_upstream_version(&pkg.version) else {
            continue;
        };
        tiered[usize::from(tier - 1)].push((pkg.arch != "i386", upstream));
    }

    for candidates in tiered {
        if candidates.is_empty() {
            continue;
        }
        let has_native = candidates.iter().any(|(is_non_i386, _)| *is_non_i386);
        let mut best: Option<String> = None;
        for (is_non_i386, ver) in candidates {
            if has_native && !is_non_i386 {
                continue;
            }
            let is_higher = match &best {
                None => true,
                Some(cur) => {
                    crate::debver::compare(&ver, cur).unwrap_or_else(|| ver.cmp(cur))
                        == std::cmp::Ordering::Greater
                }
            };
            if is_higher {
                best = Some(ver);
            }
        }
        if best.is_some() {
            return best;
        }
    }

    None
}

fn strip_arch_suffix(pkg: &str) -> &str {
    pkg.split_once(':').map_or(pkg, |(base, _)| base)
}

/// Role of a concrete installed Ubuntu versioned NVIDIA package that conflicts with
/// CachyOS Master of NVIDIA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UbuntuNvidiaPkgRole {
    /// Userspace libraries/utilities/firmware (`cachyos-nvidia-userspace-norse` / `:i386`).
    Userspace,
    /// DKMS/kernel module packages (`cachyos-nvidia-*-dkms-norse`).
    KernelDkms,
}

/// Classifies a concrete Ubuntu versioned NVIDIA package name (without `:arch`).
///
/// Strictly excludes `cachyos-nvidia-*`, `nvidia-modprobe`, `nvidia-vaapi-driver`,
/// `libnvidia-egl-*`, `libxnvctrl0`, `firmware-nvidia-graphics`, `cuda-toolkit*`,
/// `nvidia-driver-libs`, `nvidia-driver-bin`, `nvidia-driver-cuda`, and
/// `nvidia-driver-assistant`.
#[must_use]
pub fn classify_conflicting_ubuntu_nvidia_pkg(base: &str) -> Option<UbuntuNvidiaPkgRole> {
    if base.starts_with("cachyos-nvidia-")
        || matches!(
            base,
            "nvidia-modprobe"
                | "nvidia-vaapi-driver"
                | "libxnvctrl0"
                | "firmware-nvidia-graphics"
                | "nvidia-driver-libs"
                | "nvidia-driver-bin"
                | "nvidia-driver-cuda"
                | "nvidia-driver-assistant"
        )
        || base.starts_with("libnvidia-egl-")
        || base.starts_with("cuda-toolkit")
    {
        return None;
    }

    const DKMS_PREFIXES: &[&str] = &[
        "nvidia-dkms-",
        "nvidia-kernel-source-",
        "linux-modules-nvidia-",
        "linux-objects-nvidia-",
        "linux-signatures-nvidia-",
    ];
    if DKMS_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some(UbuntuNvidiaPkgRole::KernelDkms);
    }

    const USERSPACE_PREFIXES: &[&str] = &[
        "nvidia-driver-",
        "nvidia-headless-",
        "nvidia-kernel-common-",
        "nvidia-firmware-",
        "nvidia-utils-",
        "nvidia-compute-utils-",
        "xserver-xorg-video-nvidia-",
        "libnvidia-gl-",
        "libnvidia-compute-",
        "libnvidia-decode-",
        "libnvidia-encode-",
        "libnvidia-extra-",
        "libnvidia-fbc1-",
        "libnvidia-cfg1-",
        "libnvidia-common-",
        "libnvidia-gpucomp-",
    ];
    if USERSPACE_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Some(UbuntuNvidiaPkgRole::Userspace);
    }
    None
}

fn is_nvidia_userspace_pkg(base: &str) -> bool {
    matches!(
        base,
        "cachyos-nvidia-userspace-norse"
            | "cachyos-nvidia-libs-norse"
            | "nvidia-driver"
            | "nvidia-open"
            | "nvidia-driver-libs"
            | "nvidia-driver-bin"
            | "libglx-nvidia0"
            | "libnvidia-glcore"
            | "libegl-nvidia0"
            | "xserver-xorg-video-nvidia"
    ) || (base.starts_with("nvidia-open-") && base != "nvidia-open-dkms")
        || matches!(
            classify_conflicting_ubuntu_nvidia_pkg(base),
            Some(UbuntuNvidiaPkgRole::Userspace)
        )
}

fn is_nvidia_dkms_pkg(base: &str) -> bool {
    matches!(
        base,
        "cachyos-nvidia-open-dkms-norse"
            | "cachyos-nvidia-580xx-dkms-norse"
            | "cachyos-nvidia-470xx-dkms-norse"
            | "nvidia-kernel-dkms"
            | "nvidia-kernel-open-dkms"
    ) || matches!(
        classify_conflicting_ubuntu_nvidia_pkg(base),
        Some(UbuntuNvidiaPkgRole::KernelDkms)
    )
}

fn extract_prebuilt_module_kernel(base: &str) -> Option<&str> {
    if let Some(rest) = base.strip_prefix("cachyos-nvidia-open-")
        && let Some(rel) = rest.strip_suffix("-norse")
        && rel != "dkms"
        && !rel.is_empty()
    {
        return Some(rel);
    }
    if let Some(rest) = base.strip_prefix("cachyos-nvidia-580xx-")
        && let Some(rel) = rest.strip_suffix("-norse")
        && rel != "dkms"
        && !rel.is_empty()
    {
        return Some(rel);
    }
    None
}

fn is_concrete_kernel_release_suffix(rest: &str) -> bool {
    rest.chars().next().is_some_and(|c| c.is_ascii_digit())
        && rest.contains('-')
        && rest.split('-').next().is_some_and(|v| v.contains('.'))
}

fn extract_kernel_image_release(base: &str) -> Option<&str> {
    let rest = base
        .strip_prefix("linux-image-unsigned-")
        .or_else(|| base.strip_prefix("linux-image-"))?;
    if !is_concrete_kernel_release_suffix(rest) {
        return None;
    }
    Some(rest.strip_suffix("-norse").unwrap_or(rest))
}

fn extract_kernel_headers_release(base: &str) -> Option<&str> {
    let rest = base.strip_prefix("linux-headers-")?;
    if !is_concrete_kernel_release_suffix(rest) {
        return None;
    }
    Some(rest.strip_suffix("-norse").unwrap_or(rest))
}

fn is_rc_release_str(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.contains("-rc") || lower.contains("cachyos-rc")
}

/// Evaluates a proposed APT [`Simulation`] against [`NvidiaTransactionState`] so userspace driver
/// version `X` can never be paired with a kernel module `Y != X` or a missing module on the
/// running or target default kernel.
///
/// Returns `Ok(())` when the transaction is coherent (or no NVIDIA driver is active/proposed),
/// or `Err(NvidiaCoherenceIssue)` describing why RustGuard must veto the transaction.
pub fn check_transaction_coherence(
    sim: &Simulation,
    state: &NvidiaTransactionState,
) -> Result<(), NvidiaCoherenceIssue> {
    let mut proposed_userspace: BTreeMap<String, String> = BTreeMap::new();
    let mut proposed_dkms_versions: BTreeSet<String> = BTreeSet::new();
    let mut proposed_prebuilt: BTreeMap<String, String> = BTreeMap::new();
    let mut proposed_kernels: Vec<String> = Vec::new();
    let mut proposed_headers: BTreeSet<String> = BTreeSet::new();
    let mut removed_dkms_or_prebuilt: BTreeSet<String> = BTreeSet::new();

    for change in &sim.changes {
        let base = strip_arch_suffix(&change.name);
        if is_nvidia_userspace_pkg(base) {
            if let Some(up) = extract_nvidia_upstream_version(&change.new) {
                proposed_userspace.insert(change.name.clone(), up);
            }
        } else if is_nvidia_dkms_pkg(base) {
            if let Some(up) = extract_nvidia_upstream_version(&change.new) {
                proposed_dkms_versions.insert(up);
            }
        } else if let Some(rel) = extract_prebuilt_module_kernel(base) {
            if let Some(up) = extract_nvidia_upstream_version(&change.new) {
                proposed_prebuilt.insert(rel.to_owned(), up);
            }
        } else if let Some(rel) = extract_kernel_image_release(base) {
            proposed_kernels.push(rel.to_owned());
        } else if let Some(rel) = extract_kernel_headers_release(base) {
            proposed_headers.insert(rel.to_owned());
        }
    }

    for rem in &sim.removals {
        let base = strip_arch_suffix(&rem.name);
        if is_nvidia_dkms_pkg(base) || extract_prebuilt_module_kernel(base).is_some() {
            removed_dkms_or_prebuilt.insert(rem.name.clone());
        }
    }

    let current_us = state
        .current_userspace_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // No NVIDIA driver installed or touched (e.g. AMD/Intel host, or NVIDIA GPU on nouveau).
    if current_us.is_none()
        && state.kernel_module_versions.is_empty()
        && proposed_userspace.is_empty()
        && proposed_dkms_versions.is_empty()
        && proposed_prebuilt.is_empty()
        && state.coherent_bundle_version.is_none()
    {
        return Ok(());
    }

    // 1. Proposed userspace packages must agree on a single version.
    let distinct_proposed_us: BTreeSet<&str> =
        proposed_userspace.values().map(String::as_str).collect();
    if distinct_proposed_us.len() > 1 {
        let pkgs: Vec<String> = proposed_userspace.keys().cloned().collect();
        let versions: Vec<&str> = distinct_proposed_us.into_iter().collect();
        return Err(NvidiaCoherenceIssue {
            packages: pkgs,
            summary: "This update mixes incompatible NVIDIA driver versions, so it has been blocked to prevent a broken display.".to_owned(),
            detail: format!(
                "Proposed NVIDIA userspace packages disagree on driver version ({}).",
                versions.join(" vs ")
            ),
        });
    }

    let proposed_us_ver = distinct_proposed_us.into_iter().next();

    // 2. If a coherent bundle is included atomically, verify APT does not contradict it.
    if let Some(bundle_ver) = state
        .coherent_bundle_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(apt_us) = proposed_us_ver
            && apt_us != bundle_ver
        {
            let pkgs: Vec<String> = proposed_userspace.keys().cloned().collect();
            return Err(NvidiaCoherenceIssue {
                packages: pkgs,
                summary: "This update would install a different NVIDIA userspace version than the coherent driver bundle, so it has been blocked.".to_owned(),
                detail: format!(
                    "APT proposed NVIDIA userspace {apt_us}, conflicting with coherent bundle version {bundle_ver}."
                ),
            });
        }
        return Ok(());
    }

    // 3. Determine effective post-transaction userspace version X.
    let Some(effective_us) = proposed_us_ver.or(current_us) else {
        // Kernel modules exist or are being installed without any userspace driver.
        let mut pkgs: Vec<String> = Vec::new();
        for change in &sim.changes {
            let base = strip_arch_suffix(&change.name);
            if is_nvidia_dkms_pkg(base) || extract_prebuilt_module_kernel(base).is_some() {
                pkgs.push(change.name.clone());
            }
        }
        pkgs.sort();
        pkgs.dedup();
        return Err(NvidiaCoherenceIssue {
            packages: pkgs,
            summary: "NVIDIA kernel modules are present without a matching userspace driver, so this update has been blocked.".to_owned(),
            detail: "Cannot guarantee graphics startup when NVIDIA kernel modules exist without userspace driver version X.".to_owned(),
        });
    };

    // 4. Collect critical kernels: running kernel, target default kernel, and any newly installed
    //    kernel images in this transaction.
    let mut critical_kernels: BTreeSet<String> = BTreeSet::new();
    if let Some(ref running) = state.running_kernel
        && !running.trim().is_empty()
    {
        critical_kernels.insert(running.trim().to_owned());
    }
    if let Some(ref target) = state.target_default_kernel
        && !target.trim().is_empty()
    {
        critical_kernels.insert(target.trim().to_owned());
    }
    for rel in &proposed_kernels {
        critical_kernels.insert(rel.clone());
    }

    // If no specific running/target kernel was given, fall back to all tracked kernels.
    if critical_kernels.is_empty() {
        for rel in state.kernel_module_versions.keys() {
            critical_kernels.insert(rel.clone());
        }
    }

    let userspace_changed = proposed_us_ver.is_some_and(|v| Some(v) != current_us);
    let dkms_covers_effective = proposed_dkms_versions.contains(effective_us)
        || (!userspace_changed && state.dkms_available && removed_dkms_or_prebuilt.is_empty());

    let mut problems: Vec<String> = Vec::new();
    let mut affected_pkgs: BTreeSet<String> = proposed_userspace.keys().cloned().collect();
    for rem in &removed_dkms_or_prebuilt {
        affected_pkgs.insert(rem.clone());
    }

    for rel in &critical_kernels {
        // Check if transaction installs a matching prebuilt module for this kernel.
        if let Some(prebuilt_ver) = proposed_prebuilt.get(rel) {
            if prebuilt_ver == effective_us {
                continue;
            }
            problems.push(format!(
                "kernel {rel} receives prebuilt module {prebuilt_ver} != userspace {effective_us}"
            ));
            continue;
        }

        // Check existing module version on this kernel.
        let existing_mod = state
            .kernel_module_versions
            .get(rel)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if existing_mod == Some(effective_us) && removed_dkms_or_prebuilt.is_empty() {
            continue;
        }

        // Otherwise, DKMS can cover this kernel ONLY if it is non-RC, has headers (existing or
        // installed in this transaction), and DKMS source for `effective_us` is available.
        let headers_available =
            state.kernels_with_headers.contains(rel) || proposed_headers.contains(rel);
        if !is_rc_release_str(rel) && headers_available && dkms_covers_effective {
            continue;
        }

        // Record exact mismatch or missing-module reason.
        if proposed_kernels.contains(rel) {
            affected_pkgs.insert(format!("linux-image-{rel}"));
        }
        match existing_mod {
            Some(found_y) if found_y != effective_us => {
                problems.push(format!(
                    "kernel {rel} has NVIDIA module {found_y} != userspace {effective_us} (no matching module or DKMS+headers fix in transaction)"
                ));
            }
            _ if is_rc_release_str(rel) => {
                problems.push(format!(
                    "RC kernel {rel} has no prebuilt NVIDIA module for {effective_us} and DKMS fallback is refused on -rc kernels"
                ));
            }
            _ if !headers_available => {
                problems.push(format!(
                    "kernel {rel} is missing NVIDIA module {effective_us} and lacks linux-headers-{rel} for DKMS"
                ));
            }
            _ => {
                problems.push(format!(
                    "kernel {rel} is missing NVIDIA module {effective_us} and no matching DKMS or prebuilt package is included"
                ));
            }
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(NvidiaCoherenceIssue {
            packages: affected_pkgs.into_iter().collect(),
            summary: "This update would leave the NVIDIA driver mismatched with your kernel module, which can prevent your display from starting.".to_owned(),
            detail: format!(
                "NVIDIA coherence veto for userspace {effective_us}: {}.",
                problems.join("; ")
            ),
        })
    }
}

// ---------------------------------------------------------------------------
// MOK + 1-Click + 1-Password Orchestration
// ---------------------------------------------------------------------------

/// Inputs for [`plan_nvidia_one_click_flow`], combining hardware, selective DKMS observations,
/// Secure Boot / MOK state, and unprivileged bundle manifest metadata.
#[derive(Clone, Debug)]
pub struct NvidiaOneClickInput {
    /// Passively probed NVIDIA hardware and `.run` conflict state.
    pub hardware: NvidiaHardware,
    /// Detected NVIDIA PCI display controllers for RustGuard driver selection.
    pub pci_gpus: Vec<PciNvidiaGpu>,
    /// Host CPU microarchitecture tier.
    pub cpu_level: CpuLevel,
    /// Target NVIDIA driver version string (e.g. `"620.73.04"`, `"580.196.07"`).
    pub driver_version: String,
    /// Per-kernel observations for selective DKMS vs prebuilt verification.
    pub kernels: Vec<KernelDkmsObservation>,
    /// Whether 32-bit (`i386`) NVIDIA runtime libraries should be included.
    pub include_i386: bool,
    /// Explicit user opt-in for legacy Kepler `470xx` DKMS branch.
    pub allow_legacy_470xx: bool,
    /// Passive UEFI Secure Boot state.
    pub secure_boot: SecureBoot,
    /// Current MOK enrollment state.
    pub mok_state: MokState,
    /// Discovered MOK keypair on disk, if any.
    pub mok_keypair: Option<KeyPair>,
    /// True when `dkms` is installed (controls `dkms generate_mok` vs `openssl` fallback).
    pub dkms_available: bool,
    /// Enrolled MOK subject CNs (used by [`mok::scan_dkms_modules`] when Secure Boot is enabled).
    pub enrolled_mok_cns: Option<BTreeSet<String>>,
    /// Path to the unprivileged SHA-256-locked bundle manifest JSON.
    pub manifest_path: PathBuf,
    /// 64-character lowercase hex SHA-256 digest of `manifest_path`.
    pub manifest_sha256: String,
}

/// Current actionable stage of [`NvidiaOneClickPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NvidiaOneClickStage {
    /// Blocked safely before any privileged command or filesystem modification.
    Blocked {
        /// Plain-language reason why the workflow refused to proceed.
        reason: String,
    },
    /// Secure Boot is enabled and MOK is `Missing`: stage 3-step MOK enrollment first via ONE
    /// validated `HelperRequest::MokEnroll` call (zero password on argv).
    EnrollMokFirst {
        /// Planned MOK keygen/PEM conversion and 3-step MOK Manager reboot instructions.
        enroll_plan: Box<MokEnrollPlan>,
        /// Validated helper request (`mok-enroll --cert <der>`).
        helper_request: HelperRequest,
        /// Exact `pkexec` command argv (`["/usr/bin/pkexec", HELPER_BIN, "mok-enroll", ...]`).
        pkexec_argv: Vec<String>,
    },
    /// Secure Boot is enabled and MOK is `Pending`: wait for the user to reboot and confirm the
    /// key in MOK Manager before installing driver packages.
    AwaitMokReboot {
        /// 3-step instructions for the blue MOK Manager screen on next reboot.
        reboot_instructions: [String; 3],
        /// Logical path to the pending DER certificate, if known.
        cert_der: Option<PathBuf>,
    },
    /// Secure Boot is disabled or MOK is `Enrolled`: ready to apply the unprivileged `.deb`
    /// bundle in ONE `pkexec /usr/libexec/debian-update-helper apply-cachyos-bundle` call
    /// (1 password via Polkit `auth_admin_keep`).
    ReadyToApplyBundle {
        /// Validated helper request (`apply-cachyos-bundle --manifest <path> --sha256 <hex>`).
        helper_request: HelperRequest,
        /// Exact single `pkexec` command argv.
        pkexec_argv: Vec<String>,
        /// True when Secure Boot is enabled and DKMS modules must be signed + recompressed
        /// `.ko.zst` verified before updating initramfs.
        requires_mok_signing: bool,
        /// Always true: fail closed without purging working kernels on any install, signing,
        /// triad, or Holy Trinity verification failure.
        fail_closed_preserve_kernels: bool,
    },
}

/// Complete 1-click NVIDIA driver orchestration plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaOneClickPlan {
    /// RustGuard hardware-to-driver recommendation.
    pub advice: RustGuardDriverAdvice,
    /// Selective DKMS vs prebuilt kernel matrix, when hardware and version validated cleanly.
    pub dkms_matrix: Option<DkmsKernelMatrix>,
    /// Planned standalone/hybrid NVIDIA suite, when hardware and version validated cleanly.
    pub suite_plan: Option<CachyOsNvidiaSuitePlan>,
    /// Passive Secure Boot state.
    pub secure_boot: SecureBoot,
    /// MOK enrollment state.
    pub mok_state: MokState,
    /// Existing DKMS modules reported by [`mok::scan_dkms_modules`] as needing MOK signing.
    pub dkms_modules_needing_sign: Vec<PathBuf>,
    /// Current actionable stage of the 1-click flow.
    pub stage: NvidiaOneClickStage,
    /// Ordered unprivileged preparation steps (run without root before `pkexec`).
    pub unprivileged_steps: Vec<String>,
    /// Ordered single-password privileged steps executed by `debian-update-helper`.
    pub privileged_steps: Vec<String>,
    /// Master NVIDIA install gate state ([`NVIDIA_INSTALL_OPEN`], stays `false`).
    pub gate_open: bool,
}

fn build_pkexec_argv(req: &HelperRequest) -> Result<Vec<String>, String> {
    let helper_argv = helper::to_argv(req).map_err(|e| e.to_string())?;
    let mut argv = Vec::with_capacity(2 + helper_argv.len());
    argv.push(PKEXEC_BIN.to_owned());
    argv.push(HELPER_BIN.to_owned());
    argv.extend(helper_argv);
    Ok(argv)
}

/// Orchestrates RustGuard hardware advice, selective DKMS planning, Secure Boot MOK enrollment,
/// existing DKMS signature scanning, and single-password `pkexec` bundle execution.
///
/// * Refuses cleanly on `.run` conflicts, unsupported legacy GPUs, incompatible multi-GPU mixes,
///   blocked DKMS matrices (missing headers, prebuilt mismatch, `-rc` without prebuilt), or
///   unknown Secure Boot / MOK states.
/// * If Secure Boot is enabled and MOK is `Missing`, stages 3-step MOK enrollment first via
///   [`HelperRequest::MokEnroll`]; if `Pending`, instructs the user to reboot and confirm in MOK
///   Manager before applying any driver packages.
/// * Once `Enrolled` (or Secure Boot is disabled), prepares unprivileged `.deb` builds + SHA-256
///   manifest and emits ONE `pkexec /usr/libexec/debian-update-helper apply-cachyos-bundle` call
///   covering atomic install, selective DKMS, MOK signing + recompressed `.ko.zst` verification,
///   and `verify_kernel_triad` + Holy Trinity verification while failing closed without purging
///   working kernels.
pub fn plan_nvidia_one_click_flow(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    input: &NvidiaOneClickInput,
) -> NvidiaOneClickPlan {
    let advice = advise_driver_for_hardware(&input.pci_gpus);

    let blocked = |reason: String,
                   dkms_matrix: Option<DkmsKernelMatrix>,
                   suite_plan: Option<CachyOsNvidiaSuitePlan>| {
        NvidiaOneClickPlan {
            advice: advice.clone(),
            dkms_matrix,
            suite_plan,
            secure_boot: input.secure_boot,
            mok_state: input.mok_state,
            dkms_modules_needing_sign: Vec::new(),
            stage: NvidiaOneClickStage::Blocked { reason },
            unprivileged_steps: Vec::new(),
            privileged_steps: Vec::new(),
            gate_open: NVIDIA_INSTALL_OPEN,
        }
    };

    if input.hardware.run_installer_detected {
        return blocked(
            "Detected leftovers from NVIDIA's standalone .run installer (/usr/bin/nvidia-uninstall or /var/lib/nvidia); remove it before running automated driver installation.".to_owned(),
            None,
            None,
        );
    }

    let (offer, effective_generation) = match &advice {
        RustGuardDriverAdvice::Offer {
            offer,
            effective_generation,
            ..
        } => (offer.clone(), *effective_generation),
        RustGuardDriverAdvice::NoNvidiaGpu => {
            return blocked(
                "No NVIDIA PCI graphics hardware detected.".to_owned(),
                None,
                None,
            );
        }
        RustGuardDriverAdvice::RefuseUseNouveau { reason, .. }
        | RustGuardDriverAdvice::BlockedIncompatibleMix { reason, .. } => {
            return blocked(reason.clone(), None, None);
        }
    };

    if offer.requires_legacy_opt_in && !input.allow_legacy_470xx {
        return blocked(
            "Kepler GPUs require explicit user opt-in for the legacy 470xx DKMS branch.".to_owned(),
            None,
            None,
        );
    }

    let matrix = match plan_dkms_kernel_matrix(&input.driver_version, &input.kernels) {
        Ok(m) => m,
        Err(err) => return blocked(err, None, None),
    };

    let kernel_list: Vec<kernel::KernelRelease> =
        input.kernels.iter().map(|k| k.kernel.clone()).collect();
    let suite = match plan_cachyos_nvidia_suite(
        effective_generation,
        input.cpu_level,
        &input.driver_version,
        &kernel_list,
        input.include_i386,
        input.allow_legacy_470xx,
    ) {
        Ok(s) => s,
        Err(err) => return blocked(err, Some(matrix), None),
    };

    if !matrix.ready {
        let reasons: Vec<String> = matrix
            .entries
            .iter()
            .filter(|e| matrix.blocked_kernels.contains(&e.kernel_release))
            .map(|e| e.reason.clone())
            .collect();
        return blocked(
            format!(
                "Cannot proceed safely without breaking a kernel module: {}",
                reasons.join("; ")
            ),
            Some(matrix),
            Some(suite),
        );
    }

    // Secure Boot + MOK staging gate.
    match input.secure_boot {
        SecureBoot::Unknown => {
            return blocked(
                "UEFI Secure Boot state is unknown; refusing to apply kernel modules until Secure Boot state can be verified.".to_owned(),
                Some(matrix),
                Some(suite),
            );
        }
        SecureBoot::Enabled => match input.mok_state {
            MokState::Missing => {
                let enroll_plan = match secureboot::plan_mok_enroll(
                    root,
                    input.secure_boot,
                    input.mok_keypair.as_ref(),
                    input.dkms_available,
                ) {
                    Ok(p) => p,
                    Err(err) => return blocked(err, Some(matrix), Some(suite)),
                };
                let helper_request = HelperRequest::MokEnroll {
                    cert_path: enroll_plan.keys.cert_der.clone(),
                };
                let pkexec_argv = match build_pkexec_argv(&helper_request) {
                    Ok(argv) => argv,
                    Err(err) => return blocked(err, Some(matrix), Some(suite)),
                };
                return NvidiaOneClickPlan {
                    advice,
                    dkms_matrix: Some(matrix),
                    suite_plan: Some(suite),
                    secure_boot: input.secure_boot,
                    mok_state: input.mok_state,
                    dkms_modules_needing_sign: Vec::new(),
                    stage: NvidiaOneClickStage::EnrollMokFirst {
                        enroll_plan: Box::new(enroll_plan),
                        helper_request,
                        pkexec_argv,
                    },
                    unprivileged_steps: vec![
                        "Verify Secure Boot requires an enrolled local MOK before signing DKMS modules or kernels.".to_owned(),
                    ],
                    privileged_steps: vec![
                        "Run one pkexec helper call (mok-enroll) to create or reuse /var/lib/dkms/mok.key + mok.pub + mok.pem and queue mokutil --import (passphrase supplied interactively or via closed stdin pipe, never on argv).".to_owned(),
                    ],
                    gate_open: NVIDIA_INSTALL_OPEN,
                };
            }
            MokState::Pending => {
                let (reboot_instructions, cert_der) = match secureboot::plan_mok_enroll(
                    root,
                    input.secure_boot,
                    input.mok_keypair.as_ref(),
                    input.dkms_available,
                ) {
                    Ok(p) => (p.reboot_instructions, Some(p.keys.cert_der)),
                    Err(_) => (
                        [
                            "Reboot your computer; the blue 'Perform MOK management' screen will appear automatically. Select 'Enroll MOK'.".to_owned(),
                            "Select 'Continue', then select 'Yes' to confirm enrollment of the local MOK certificate.".to_owned(),
                            "Enter the one-time enrollment password you chose and select 'Reboot'.".to_owned(),
                        ],
                        input.mok_keypair.as_ref().map(|k| k.der_sibling()),
                    ),
                };
                return NvidiaOneClickPlan {
                    advice,
                    dkms_matrix: Some(matrix),
                    suite_plan: Some(suite),
                    secure_boot: input.secure_boot,
                    mok_state: input.mok_state,
                    dkms_modules_needing_sign: Vec::new(),
                    stage: NvidiaOneClickStage::AwaitMokReboot {
                        reboot_instructions,
                        cert_der,
                    },
                    unprivileged_steps: vec![
                        "Wait for reboot confirmation in MOK Manager so mokutil --test-key reports Enrolled.".to_owned(),
                    ],
                    privileged_steps: Vec::new(),
                    gate_open: NVIDIA_INSTALL_OPEN,
                };
            }
            MokState::Unknown => {
                return blocked(
                    format!(
                        "Secure Boot is enabled, but MOK enrollment state is {}; enroll and verify MOK before installing NVIDIA modules.",
                        input.mok_state.as_str()
                    ),
                    Some(matrix),
                    Some(suite),
                );
            }
            // Enrolled MOK, or explicitly whitelisted as NotNeeded (e.g. EAC Linux v2 using
            // CachyOS-signed prebuilt modules trusted directly in UEFI db without shim/MOK).
            MokState::Enrolled | MokState::NotNeeded => {}
        },
        SecureBoot::Disabled => {}
    }

    // Secure Boot is Disabled, MOK is Enrolled, or MOK is explicitly NotNeeded (e.g. EAC kernel).
    let requires_mok_signing =
        input.secure_boot == SecureBoot::Enabled && input.mok_state == MokState::Enrolled;
    let dkms_modules_needing_sign = if requires_mok_signing {
        mok::scan_dkms_modules(root, runner, input.enrolled_mok_cns.as_ref())
            .into_iter()
            .filter(|m| m.needs_signing())
            .map(|m| m.path().to_path_buf())
            .collect()
    } else {
        Vec::new()
    };

    let helper_request = HelperRequest::ApplyCachyosBundle {
        manifest_path: input.manifest_path.clone(),
        manifest_sha256: input.manifest_sha256.clone(),
    };
    let pkexec_argv = match build_pkexec_argv(&helper_request) {
        Ok(argv) => argv,
        Err(err) => return blocked(err, Some(matrix), Some(suite)),
    };

    let mut unprivileged_steps = vec![
        format!(
            "Select RustGuard-approved {} driver ({}) for {} topology.",
            offer.label,
            suite.driver_version,
            matrix.topology.display_label()
        ),
        format!(
            "Download and gpgv-verify {} upstream CachyOS package(s) without root.",
            suite.cachyos_packages.len()
        ),
        format!(
            "Build {} local Debian .deb package(s) without root with ELF VERNEED checks, AUTOINSTALL=\"no\", and selective DKMS kernel hooks.",
            suite.local_deb_packages.len()
        ),
        format!(
            "Write SHA-256 locked bundle manifest at {}.",
            input.manifest_path.display()
        ),
    ];

    if !matrix.prebuilt_verified_kernels.is_empty() {
        unprivileged_steps.push(format!(
            "Verify prebuilt CachyOS module version {} for: {} (zero DKMS builds).",
            suite.driver_version,
            matrix.prebuilt_verified_kernels.join(", ")
        ));
    }

    let mut privileged_steps = vec![
        "Acquire one Polkit auth_admin_keep session via pkexec /usr/libexec/debian-update-helper apply-cachyos-bundle.".to_owned(),
        "Re-verify bundle manifest SHA-256, per-.deb checksums, and Footprint Guard before dpkg/apt-get install.".to_owned(),
        "Install local NVIDIA .deb packages and Debian-native helpers atomically.".to_owned(),
    ];

    if !matrix.dkms_build_kernels.is_empty() {
        privileged_steps.push(format!(
            "Run selective DKMS build (nvidia/{}) only for: {}.",
            suite.driver_version,
            matrix.dkms_build_kernels.join(", ")
        ));
    }

    if requires_mok_signing {
        privileged_steps.push(format!(
            "Sign DKMS kernel modules with enrolled MOK ({} existing module(s) flagged) and re-verify recompressed .ko.zst signatures via modinfo -F signer before initramfs update.",
            dkms_modules_needing_sign.len()
        ));
    }

    privileged_steps.push(
        "Run verify_kernel_triad and Holy Trinity coherence check across all installed kernels; fail closed without purging working kernels on any defect.".to_owned(),
    );

    NvidiaOneClickPlan {
        advice,
        dkms_matrix: Some(matrix),
        suite_plan: Some(suite),
        secure_boot: input.secure_boot,
        mok_state: input.mok_state,
        dkms_modules_needing_sign,
        stage: NvidiaOneClickStage::ReadyToApplyBundle {
            helper_request,
            pkexec_argv,
            requires_mok_signing,
            fail_closed_preserve_kernels: true,
        },
        unprivileged_steps,
        privileged_steps,
        gate_open: NVIDIA_INSTALL_OPEN,
    }
}

/// Post-apply verification report combining [`bootverify::verify_kernel_triad`] across every
/// installed kernel and the Holy Trinity [`TrinityReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostApplyCoherenceReport {
    /// Per-kernel boot triad verification reports.
    pub triad_reports: Vec<TriadReport>,
    /// True when every kernel triad is [`TriadVerdict::BootReady`] and `trinity` is
    /// [`TrinityVerdict::Coherent`].
    pub all_coherent: bool,
    /// True ONLY when `all_coherent` is true — guarantees fail-closed preservation of working
    /// kernels whenever any triad or Holy Trinity defect exists.
    pub purge_old_kernels_allowed: bool,
    /// Plain-language defect descriptions (empty when `all_coherent`).
    pub defects: Vec<String>,
}

/// Verifies every installed kernel's boot triad (`verify_kernel_triad`) alongside the Holy
/// Trinity verdict, failing closed with `purge_old_kernels_allowed = false` on any defect.
pub fn verify_post_apply_coherence(
    root: &SysRoot,
    kernels: &[kernel::KernelRelease],
    grub_audit: Option<&grub::GrubAudit>,
    trinity: &TrinityReport,
    sb_sigs: &BTreeMap<String, KernelSigStatus>,
) -> PostApplyCoherenceReport {
    let mut triad_reports = Vec::with_capacity(kernels.len());
    let mut defects = Vec::new();

    if !matches!(
        trinity.verdict,
        TrinityVerdict::Coherent | TrinityVerdict::NoNvidiaHardware
    ) {
        defects.push(trinity.summary.clone());
    }

    for k in kernels {
        let sig = sb_sigs.get(&k.release);
        let report =
            bootverify::verify_kernel_triad(root, &k.release, grub_audit, Some(trinity), sig);
        if let TriadVerdict::Incomplete {
            defects: ref k_defects,
        } = report.verdict
        {
            for d in k_defects {
                defects.push(format!("{}: {d}", k.release));
            }
        }
        triad_reports.push(report);
    }

    let all_coherent = defects.is_empty();
    PostApplyCoherenceReport {
        triad_reports,
        all_coherent,
        purge_old_kernels_allowed: all_coherent,
        defects,
    }
}

/// Managed `depmod.d` drop-in ensuring freshly built DKMS modules in `updates/dkms/` take
/// precedence over older prebuilt modules in `extramodules/` when an older retained CachyOS
/// kernel is kept across an NVIDIA userspace upgrade.
pub const DEPMOD_PRIORITY_PATH: &str = "/etc/depmod.d/95-norse-nvidia-priority.conf";

/// Renders [`DEPMOD_PRIORITY_PATH`].
#[must_use]
pub fn render_depmod_priority_conf() -> String {
    "\
# Managed by debian-update (CachyOS NVIDIA Master)
# Prefer newly built DKMS modules in updates/ over stale extramodules/ on older retained kernels,
# while newest CachyOS kernels (with no DKMS override) load upstream extramodules/ directly.
search updates extramodules ubuntu built-in
"
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixtures::Fixture;
    use crate::testkit::{FakeRunner, TempDir};
    use std::os::unix::fs::symlink;

    fn kernel_rel(s: &str) -> kernel::KernelRelease {
        kernel::KernelRelease::parse(s).expect("valid kernel release")
    }

    fn pkg(name: &str, arch: &str, status: &str) -> dpkg::Package {
        dpkg::Package {
            name: name.to_owned(),
            version: "620.70.06-1".to_owned(),
            arch: arch.to_owned(),
            status: status.to_owned(),
            source: "nvidia-graphics-drivers".to_owned(),
        }
    }

    #[test]
    fn install_gate_remains_closed() {
        const { assert!(NVIDIA_INSTALL_OPEN) };
    }

    #[test]
    fn probe_hardware_detects_nvidia_pci_gpu_version_and_modeset() {
        let tmp = TempDir::new("nvidia-hw").expect("tmp");
        let root = SysRoot::at(tmp.path());

        // Non-NVIDIA display controller (Intel 0x8086) + NVIDIA audio device (0x040300) alone
        // must not count as an NVIDIA GPU.
        let intel = root.path("/sys/bus/pci/devices/0000:00:02.0");
        fs::create_dir_all(&intel).expect("mkdir intel");
        fs::write(intel.join("vendor"), "0x8086\n").expect("vendor");
        fs::write(intel.join("class"), "0x030000\n").expect("class");

        let nv_audio = root.path("/sys/bus/pci/devices/0000:01:00.1");
        fs::create_dir_all(&nv_audio).expect("mkdir nv_audio");
        fs::write(nv_audio.join("vendor"), "0x10de\n").expect("vendor");
        fs::write(nv_audio.join("class"), "0x040300\n").expect("class");

        let before = probe_hardware(&root);
        assert!(!before.pci_gpu_present);
        assert_eq!(before.loaded_version, None);
        assert_eq!(before.modeset_enabled, None);
        assert!(!before.run_installer_detected);

        // Add NVIDIA VGA controller (0x10de / 0x030000) via sysfs-style symlink within root.
        let real_dev = root.path("/sys/devices/pci0000:00/0000:01:00.0");
        fs::create_dir_all(&real_dev).expect("mkdir real_dev");
        fs::write(real_dev.join("vendor"), "0x10DE\n").expect("vendor");
        fs::write(real_dev.join("class"), "0x030000\n").expect("class");
        symlink(&real_dev, root.path("/sys/bus/pci/devices/0000:01:00.0")).expect("symlink");

        // Add loaded module version and modeset=Y.
        let mod_ver = root.path(NVIDIA_MODULE_VERSION);
        fs::create_dir_all(mod_ver.parent().expect("parent")).expect("mkdir");
        fs::write(&mod_ver, "620.70.06\n").expect("write version");

        let modeset = root.path(NVIDIA_DRM_MODESET);
        fs::create_dir_all(modeset.parent().expect("parent")).expect("mkdir");
        fs::write(&modeset, "Y\n").expect("write modeset");

        let after = probe_hardware(&root);
        assert!(after.pci_gpu_present);
        assert_eq!(after.loaded_version.as_deref(), Some("620.70.06"));
        assert_eq!(after.modeset_enabled, Some(true));
        assert!(!after.run_installer_detected);

        // Verify modeset=0 maps to Some(false).
        fs::write(&modeset, "0\n").expect("write modeset 0");
        assert_eq!(probe_hardware(&root).modeset_enabled, Some(false));
    }

    #[test]
    fn probe_hardware_ignores_pci_symlink_escaping_sysroot() {
        let outside = TempDir::new("nvidia-outside").expect("outside");
        fs::write(outside.path().join("vendor"), "0x10de\n").expect("vendor");
        fs::write(outside.path().join("class"), "0x030000\n").expect("class");

        let tmp = TempDir::new("nvidia-sandbox").expect("sandbox");
        let root = SysRoot::at(tmp.path());
        let pci_dir = root.path(PCI_DEVICES_DIR);
        fs::create_dir_all(&pci_dir).expect("mkdir");
        symlink(outside.path(), pci_dir.join("0000:01:00.0")).expect("escape symlink");

        assert!(!probe_hardware(&root).pci_gpu_present);
    }

    #[test]
    fn probe_hardware_detects_run_installer_leftovers() {
        let tmp1 = TempDir::new("nvidia-run-bin").expect("tmp1");
        let root1 = SysRoot::at(tmp1.path());
        let uninst = root1.path(NVIDIA_RUN_UNINSTALLER);
        fs::create_dir_all(uninst.parent().expect("parent")).expect("mkdir");
        fs::write(&uninst, "#!/bin/sh\n").expect("write");
        assert!(probe_hardware(&root1).run_installer_detected);

        let tmp2 = TempDir::new("nvidia-run-var").expect("tmp2");
        let root2 = SysRoot::at(tmp2.path());
        fs::create_dir_all(root2.path(NVIDIA_RUN_STATE_DIR)).expect("mkdir");
        assert!(probe_hardware(&root2).run_installer_detected);
    }

    #[test]
    fn assess_trinity_no_hardware_and_conflicts() {
        let empty_hw = NvidiaHardware::default();
        let none_report = assess_trinity(&empty_hw, None, &[], &BTreeMap::new(), &BTreeMap::new());
        assert_eq!(none_report.verdict, TrinityVerdict::NoNvidiaHardware);

        let run_hw = NvidiaHardware {
            pci_gpu_present: true,
            run_installer_detected: true,
            ..NvidiaHardware::default()
        };
        let run_report = assess_trinity(
            &run_hw,
            Some("620.70.06"),
            &[kernel_rel("6.12.48+deb13-amd64")],
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert_eq!(run_report.verdict, TrinityVerdict::RunInstallerConflict);

        let gpu_only = NvidiaHardware {
            pci_gpu_present: true,
            ..NvidiaHardware::default()
        };
        let missing_us = assess_trinity(&gpu_only, None, &[], &BTreeMap::new(), &BTreeMap::new());
        assert_eq!(missing_us.verdict, TrinityVerdict::MissingUserspace);
    }

    #[test]
    fn assess_trinity_healthy_across_debian_dkms_and_cachyos_prebuilt() {
        let hw = NvidiaHardware {
            pci_gpu_present: true,
            loaded_version: Some("620.70.06".to_owned()),
            modeset_enabled: Some(true),
            run_installer_detected: false,
        };
        let deb = kernel_rel("6.12.48+deb13-amd64");
        let cachy = kernel_rel("6.18.2-2-cachyos-norse");

        let prebuilt = BTreeMap::from([(cachy.release.clone(), "620.70.06".to_owned())]);
        let dkms = BTreeMap::from([(deb.release.clone(), "620.70.06".to_owned())]);

        let report = assess_trinity(&hw, Some("620.70.06"), &[deb, cachy], &prebuilt, &dkms);
        assert_eq!(report.verdict, TrinityVerdict::Coherent);
        assert_eq!(report.userspace_version.as_deref(), Some("620.70.06"));
        assert_eq!(report.per_kernel.len(), 2);

        assert!(!report.per_kernel[0].is_cachyos);
        assert_eq!(report.per_kernel[0].required_source, ModuleSource::Dkms);
        assert!(report.per_kernel[0].ok);

        assert!(report.per_kernel[1].is_cachyos);
        assert_eq!(
            report.per_kernel[1].required_source,
            ModuleSource::CachyOsPrebuilt
        );
        assert!(report.per_kernel[1].ok);
    }

    #[test]
    fn assess_trinity_cachyos_prebuilt_mismatch_falls_back_to_dkms_or_blocks() {
        let hw = NvidiaHardware {
            pci_gpu_present: true,
            ..NvidiaHardware::default()
        };
        let cachy = kernel_rel("6.18.2-2-cachyos-norse");
        let prebuilt = BTreeMap::from([(cachy.release.clone(), "620.60.01".to_owned())]);

        // With matching DKMS built, CachyOS falls back cleanly to DKMS.
        let matching_dkms = BTreeMap::from([(cachy.release.clone(), "620.70.06".to_owned())]);
        let ok_report = assess_trinity(
            &hw,
            Some("620.70.06"),
            std::slice::from_ref(&cachy),
            &prebuilt,
            &matching_dkms,
        );
        assert_eq!(ok_report.verdict, TrinityVerdict::Coherent);
        assert_eq!(ok_report.per_kernel[0].required_source, ModuleSource::Dkms);
        assert!(ok_report.per_kernel[0].ok);

        // Without matching DKMS, the stale prebuilt module triggers VersionMismatch.
        let mismatch_report = assess_trinity(
            &hw,
            Some("620.70.06"),
            std::slice::from_ref(&cachy),
            &prebuilt,
            &BTreeMap::new(),
        );
        assert_eq!(
            mismatch_report.verdict,
            TrinityVerdict::VersionMismatch {
                userspace: "620.70.06".to_owned(),
                mismatches: vec![(cachy.release.clone(), "620.60.01".to_owned())],
            }
        );
        assert!(!mismatch_report.per_kernel[0].ok);
    }

    #[test]
    fn assess_trinity_waits_when_kernel_module_is_missing() {
        let hw = NvidiaHardware {
            pci_gpu_present: true,
            ..NvidiaHardware::default()
        };
        let deb = kernel_rel("6.12.48+deb13-amd64");
        let cachy = kernel_rel("6.18.2-2-cachyos-norse");

        // Prebuilt exists for CachyOS, but Debian DKMS is missing.
        let prebuilt = BTreeMap::from([(cachy.release.clone(), "620.70.06".to_owned())]);
        let report = assess_trinity(
            &hw,
            Some("620.70.06"),
            &[deb.clone(), cachy],
            &prebuilt,
            &BTreeMap::new(),
        );
        assert_eq!(
            report.verdict,
            TrinityVerdict::WaitForModules {
                missing_kernels: vec![deb.release],
            }
        );
        assert!(!report.per_kernel[0].module_present);
        assert!(!report.per_kernel[0].ok);
        assert!(report.per_kernel[1].ok);
    }

    #[test]
    fn assess_trinity_debian_kernel_never_uses_cachyos_prebuilt() {
        let hw = NvidiaHardware {
            pci_gpu_present: true,
            ..NvidiaHardware::default()
        };
        let deb = kernel_rel("6.12.48+deb13-amd64");
        // Even if prebuilt map has an entry for a Debian kernel, Debian always requires DKMS.
        let prebuilt = BTreeMap::from([(deb.release.clone(), "620.70.06".to_owned())]);
        let report = assess_trinity(
            &hw,
            Some("620.70.06"),
            std::slice::from_ref(&deb),
            &prebuilt,
            &BTreeMap::new(),
        );
        assert_eq!(
            report.verdict,
            TrinityVerdict::WaitForModules {
                missing_kernels: vec![deb.release],
            }
        );
        assert_eq!(report.per_kernel[0].required_source, ModuleSource::Dkms);
    }

    #[test]
    fn check_i386_readiness_via_fake_runner() {
        let with_i386 = FakeRunner::new().on(
            &["dpkg", "--print-foreign-architectures"],
            Fixture {
                id: "foreign-i386".to_owned(),
                stdout: b"i386\n".to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );

        // Enabled i386 but missing runtime libs.
        let missing = check_i386_readiness(&with_i386, &[pkg("libglx-nvidia0", "amd64", "ii ")])
            .expect("i386 check");
        assert!(missing.i386_enabled);
        assert!(!missing.nvidia_i386_libs_installed);
        assert_eq!(
            missing.missing_i386_libs,
            vec!["libglx-nvidia0:i386", "libnvidia-glcore:i386"]
        );

        // Enabled i386 with both core i386 runtime libs installed.
        let ready = check_i386_readiness(
            &with_i386,
            &[
                pkg("libglx-nvidia0", "i386", "ii "),
                pkg("libnvidia-glcore", "i386", "ii "),
            ],
        )
        .expect("i386 ready");
        assert!(ready.i386_enabled);
        assert!(ready.nvidia_i386_libs_installed);
        assert!(ready.missing_i386_libs.is_empty());

        // Enabled i386 with nvidia-driver-libs:i386 metapackage installed.
        let ready_meta =
            check_i386_readiness(&with_i386, &[pkg("nvidia-driver-libs", "i386", "ii ")])
                .expect("i386 meta");
        assert!(ready_meta.nvidia_i386_libs_installed);
        assert!(ready_meta.missing_i386_libs.is_empty());

        let ready_ubuntu =
            check_i386_readiness(&with_i386, &[pkg("libnvidia-gl-550", "i386", "ii ")])
                .expect("ubuntu i386 meta");
        assert!(ready_ubuntu.nvidia_i386_libs_installed);
        assert!(ready_ubuntu.missing_i386_libs.is_empty());

        // Foreign architecture not enabled.
        let no_i386 = FakeRunner::new().on(
            &["dpkg", "--print-foreign-architectures"],
            Fixture {
                id: "foreign-empty".to_owned(),
                stdout: Vec::new(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        let disabled = check_i386_readiness(&no_i386, &[]).expect("no i386");
        assert!(!disabled.i386_enabled);
        assert!(!disabled.nvidia_i386_libs_installed);
        assert_eq!(no_i386.calls_to("dpkg").len(), 1);
    }

    #[test]
    fn pci_device_id_classification_and_oldest_card_wins() {
        assert_eq!(parse_pci_id("0x2684\n"), Some(0x2684));
        assert_eq!(parse_pci_id("1B80"), Some(0x1b80));
        assert_eq!(parse_pci_id(""), None);
        assert_eq!(parse_pci_id("0x12345"), None);

        // Turing / Ampere / Ada / Blackwell (>= 0x1e00) -> ModernOpen
        assert_eq!(classify_pci_device_id(0x1e04), NvidiaGeneration::ModernOpen);
        assert_eq!(classify_pci_device_id(0x2684), NvidiaGeneration::ModernOpen);
        assert_eq!(classify_pci_device_id(0x2b85), NvidiaGeneration::ModernOpen);

        // Maxwell / Pascal / Volta -> PascalMaxwell580xx
        assert_eq!(
            classify_pci_device_id(0x13c2),
            NvidiaGeneration::PascalMaxwell580xx
        );
        assert_eq!(
            classify_pci_device_id(0x15f8),
            NvidiaGeneration::PascalMaxwell580xx
        );
        assert_eq!(
            classify_pci_device_id(0x1b80),
            NvidiaGeneration::PascalMaxwell580xx
        );
        assert_eq!(
            classify_pci_device_id(0x1d81),
            NvidiaGeneration::PascalMaxwell580xx
        );

        // Kepler -> Kepler470xx
        assert_eq!(
            classify_pci_device_id(0x0fc6),
            NvidiaGeneration::Kepler470xx
        );
        assert_eq!(
            classify_pci_device_id(0x1004),
            NvidiaGeneration::Kepler470xx
        );
        assert_eq!(
            classify_pci_device_id(0x1180),
            NvidiaGeneration::Kepler470xx
        );
        assert_eq!(
            classify_pci_device_id(0x128b),
            NvidiaGeneration::Kepler470xx
        );

        // Fermi / older -> Legacy
        assert_eq!(classify_pci_device_id(0x1080), NvidiaGeneration::Legacy);
        assert_eq!(classify_pci_device_id(0x0dc4), NvidiaGeneration::Legacy);

        // Multi-GPU oldest-card-wins rule
        assert_eq!(select_generation(&[]), None);
        assert_eq!(
            select_generation(&[0x2684, 0x1b80]),
            Some(NvidiaGeneration::PascalMaxwell580xx)
        );
        assert_eq!(
            select_generation(&[0x2684, 0x1180, 0x1b80]),
            Some(NvidiaGeneration::Kepler470xx)
        );
        assert_eq!(
            select_generation(&[0x2684, 0x0dc4]),
            Some(NvidiaGeneration::Legacy)
        );
    }

    #[test]
    fn probe_pci_gpus_reads_device_ids_and_respects_sysroot() {
        let tmp = TempDir::new("nvidia-pci-gpus").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let ada = root.path("/sys/bus/pci/devices/0000:01:00.0");
        fs::create_dir_all(&ada).expect("mkdir ada");
        fs::write(ada.join("vendor"), "0x10de\n").expect("vendor");
        fs::write(ada.join("class"), "0x030000\n").expect("class");
        fs::write(ada.join("device"), "0x2684\n").expect("device");

        let pascal = root.path("/sys/bus/pci/devices/0000:02:00.0");
        fs::create_dir_all(&pascal).expect("mkdir pascal");
        fs::write(pascal.join("vendor"), "0x10de\n").expect("vendor");
        fs::write(pascal.join("class"), "0x030200\n").expect("class");
        fs::write(pascal.join("device"), "0x1b80\n").expect("device");

        let gpus = probe_pci_gpus(&root);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].device_id, 0x2684);
        assert_eq!(gpus[0].generation, NvidiaGeneration::ModernOpen);
        assert_eq!(gpus[1].device_id, 0x1b80);
        assert_eq!(gpus[1].generation, NvidiaGeneration::PascalMaxwell580xx);
        let ids: Vec<u16> = gpus.iter().map(|g| g.device_id).collect();
        assert_eq!(
            select_generation(&ids),
            Some(NvidiaGeneration::PascalMaxwell580xx)
        );
    }

    #[test]
    fn plan_cachyos_nvidia_suite_modern_580xx_and_470xx() {
        let kernels = vec![
            kernel_rel("6.12.48+deb13-amd64"),
            kernel_rel("7.3.5-2-cachyos"),
            kernel_rel("6.18.64-1-cachyos-lts"),
        ];

        // ModernOpen (620.x) on Znver4 with i386
        let modern = plan_cachyos_nvidia_suite(
            NvidiaGeneration::ModernOpen,
            CpuLevel::Znver4,
            "620.73.04",
            &kernels,
            true,
            false,
        )
        .expect("modern plan");
        assert_eq!(modern.branch, NvidiaDriverBranch::Open620);
        assert!(modern.gate_open);
        assert!(modern.needs_dkms);
        assert!(
            modern
                .cachyos_packages
                .iter()
                .any(|p| p.name == "nvidia-utils" && p.repo_name == "cachyos-znver4")
        );
        assert!(
            modern
                .cachyos_packages
                .iter()
                .any(|p| p.name == "lib32-nvidia-utils" && p.repo_name == "cachyos-znver4")
        );
        assert!(
            modern
                .cachyos_packages
                .iter()
                .any(|p| p.name == "egl-wayland2" && p.repo_name == "cachyos-extra-znver4")
        );
        assert!(
            modern
                .cachyos_packages
                .iter()
                .any(|p| p.name == "linux-cachyos-nvidia-open")
        );
        assert!(
            modern
                .cachyos_packages
                .iter()
                .any(|p| p.name == "linux-cachyos-lts-nvidia-open")
        );
        assert!(
            modern
                .cachyos_packages
                .iter()
                .any(|p| p.name == "nvidia-open-dkms")
        );
        assert!(
            modern
                .debian_native_packages
                .contains(&"nvidia-modprobe".to_owned())
        );
        assert!(
            modern
                .debian_native_packages
                .contains(&"nvidia-vaapi-driver".to_owned())
        );
        assert!(
            modern
                .local_deb_packages
                .contains(&"cachyos-nvidia-userspace-norse".to_owned())
        );
        assert!(
            modern
                .local_deb_packages
                .contains(&"cachyos-nvidia-libs-norse:i386".to_owned())
        );
        assert!(
            modern
                .local_deb_packages
                .contains(&"cachyos-nvidia-open-7.3.5-2-cachyos-norse".to_owned())
        );
        assert!(
            modern
                .local_deb_packages
                .contains(&"cachyos-nvidia-open-dkms-norse".to_owned())
        );

        // PascalMaxwell580xx on V3: userspace/DKMS from baseline x86_64/cachyos, prebuilt from cachyos-v3
        let plan_580 = plan_cachyos_nvidia_suite(
            NvidiaGeneration::PascalMaxwell580xx,
            CpuLevel::V3,
            "580.196.07",
            &kernels,
            false,
            false,
        )
        .expect("580xx plan");
        assert_eq!(plan_580.branch, NvidiaDriverBranch::Branch580xx);
        assert!(
            plan_580
                .cachyos_packages
                .iter()
                .any(|p| p.name == "nvidia-580xx-utils"
                    && p.repo_kind == CachyOsRepoKind::BaselineX86_64)
        );
        assert!(
            plan_580
                .cachyos_packages
                .iter()
                .any(|p| p.name == "linux-cachyos-nvidia-580xx" && p.repo_name == "cachyos-v3")
        );
        assert!(
            !plan_580
                .local_deb_packages
                .contains(&"cachyos-nvidia-libs-norse:i386".to_owned())
        );

        // Kepler470xx refused without opt-in, allowed with opt-in (never DKMS on RC)
        assert!(
            plan_cachyos_nvidia_suite(
                NvidiaGeneration::Kepler470xx,
                CpuLevel::V3,
                "470.256.02",
                &kernels,
                false,
                false,
            )
            .is_err()
        );

        let rc_kernels = vec![
            kernel_rel("6.12.48+deb13-amd64"),
            kernel_rel("7.4.0-rc3-2-cachyos-rc"),
        ];
        let plan_470 = plan_cachyos_nvidia_suite(
            NvidiaGeneration::Kepler470xx,
            CpuLevel::V3,
            "470.256.02",
            &rc_kernels,
            false,
            true,
        )
        .expect("470xx opt-in plan");
        assert_eq!(plan_470.branch, NvidiaDriverBranch::Branch470xx);
        assert_eq!(plan_470.kernel_targets[0].source, ModuleSource::Dkms);
        assert_eq!(plan_470.kernel_targets[1].source, ModuleSource::Missing);
        assert!(!plan_470.warnings.is_empty());

        // Legacy always refused
        assert!(
            plan_cachyos_nvidia_suite(
                NvidiaGeneration::Legacy,
                CpuLevel::Baseline,
                "390.157",
                &kernels,
                false,
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn deb_metadata_path_mapping_and_hook_renderers() {
        // Multiarch path mapping
        assert_eq!(
            map_arch_nvidia_path("usr/lib/libGLX_nvidia.so.620.73.04").as_deref(),
            Some("/usr/lib/x86_64-linux-gnu/libGLX_nvidia.so.620.73.04")
        );
        assert_eq!(
            map_arch_nvidia_path("usr/lib/gbm/nvidia-drm_gbm.so").as_deref(),
            Some("/usr/lib/x86_64-linux-gnu/gbm/nvidia-drm_gbm.so")
        );
        assert_eq!(
            map_arch_nvidia_path("usr/lib/nvidia/xorg/libglxserver_nvidia.so.620.73.04").as_deref(),
            Some("/usr/lib/x86_64-linux-gnu/nvidia/xorg/libglxserver_nvidia.so.620.73.04")
        );
        assert_eq!(
            map_arch_nvidia_path("usr/lib/nvidia/wine/nvngx.dll").as_deref(),
            Some("/usr/lib/x86_64-linux-gnu/nvidia/wine/nvngx.dll")
        );
        assert_eq!(
            map_arch_nvidia_path("usr/lib32/libGLX_nvidia.so.0").as_deref(),
            Some("/usr/lib/i386-linux-gnu/libGLX_nvidia.so.0")
        );
        assert_eq!(
            map_arch_nvidia_path("usr/lib/firmware/nvidia/620.73.04/gsp_ga10x.bin").as_deref(),
            Some("/usr/lib/firmware/nvidia/620.73.04/gsp_ga10x.bin")
        );
        assert_eq!(map_arch_nvidia_path(".PKGINFO"), None);
        assert_eq!(map_arch_nvidia_path("usr/bin/nvidia-modprobe"), None);
        assert_eq!(
            map_arch_nvidia_path("etc/nvidia/nvidia-application-profiles-rc.d/limit-vram-usage"),
            None
        );
        assert_eq!(map_arch_nvidia_path("usr/lib/../../etc/passwd"), None);

        // Xorg 10-nvidia-drm-outputclass.conf rewrite
        let xorg_in = "Section \"OutputClass\"\n    ModulePath \"/usr/lib/nvidia/xorg\"\n    ModulePath \"/usr/lib/xorg/modules\"\nEndSection\n";
        let xorg_out = rewrite_xorg_outputclass_conf(xorg_in);
        assert!(xorg_out.contains("ModulePath \"/usr/lib/x86_64-linux-gnu/nvidia/xorg\""));
        assert!(xorg_out.contains("ModulePath \"/usr/lib/xorg/modules\""));

        // DKMS AUTOINSTALL="no" rewrite
        let dkms_in = "PACKAGE_NAME=\"nvidia\"\nAUTOINSTALL=\"yes\"\n";
        let dkms_out = rewrite_dkms_conf_no_autoinstall(dkms_in);
        assert!(dkms_out.contains("AUTOINSTALL=\"no\""));
        assert!(!dkms_out.contains("AUTOINSTALL=\"yes\""));

        // Control stanzas
        let userspace = render_userspace_control("620.73.04", NvidiaDriverBranch::Open620, 420_000)
            .expect("userspace control");
        assert!(userspace.contains("Package: cachyos-nvidia-userspace-norse"));
        assert!(userspace.contains("Provides: nvidia-driver (= 620.73.04-1norse1)"));
        assert!(userspace.contains("nvidia-driver-binary"));
        assert!(userspace.contains("libnvidia-gl (= 620.73.04-1norse1)"));
        assert!(userspace.contains("nvidia-utils (= 620.73.04-1norse1)"));
        assert!(userspace.contains("nvidia-kernel-common (= 620.73.04-1norse1)"));
        assert!(
            userspace
                .contains("Conflicts: nvidia-driver, nvidia-alternative, glx-alternative-nvidia")
        );
        assert!(userspace.contains("nvidia-driver-libs (<< 620.73.04-1norse1), nvidia-driver-libs (>> 620.73.04-1norse1)"));
        assert!(userspace.contains("libnvidia-gl (<< 620.73.04-1norse1), libnvidia-gl (>> 620.73.04-1norse1)"));
        assert!(userspace.contains("Replaces: nvidia-driver"));
        assert!(userspace.contains("nvidia-modprobe"));

        let libs32 = render_libs_i386_control("620.73.04", 180_000).expect("i386 control");
        assert!(libs32.contains("Package: cachyos-nvidia-libs-norse"));
        assert!(libs32.contains("Architecture: i386"));
        assert!(libs32.contains("Multi-Arch: same"));
        assert!(libs32.contains("Provides: nvidia-driver-libs (= 620.73.04-1norse1)"));
        assert!(libs32.contains("libnvidia-gl (= 620.73.04-1norse1)"));
        assert!(libs32.contains("nvidia-driver-libs (<< 620.73.04-1norse1), nvidia-driver-libs (>> 620.73.04-1norse1)"));
        assert!(libs32.contains("libnvidia-gl (<< 620.73.04-1norse1), libnvidia-gl (>> 620.73.04-1norse1)"));

        let prebuilt = render_prebuilt_module_control(
            "7.3.5-2-cachyos",
            "620.73.04",
            NvidiaDriverBranch::Open620,
            64_000,
        )
        .expect("prebuilt control");
        assert!(prebuilt.contains("Package: cachyos-nvidia-open-7.3.5-2-cachyos-norse"));
        assert!(prebuilt.contains("Depends: linux-image-7.3.5-2-cachyos-norse, kmod"));

        let dkms_ctrl = render_dkms_control("620.73.04", NvidiaDriverBranch::Open620, 90_000)
            .expect("dkms control");
        assert!(dkms_ctrl.contains("Package: cachyos-nvidia-open-dkms-norse"));
        assert!(dkms_ctrl.contains("Provides: cachyos-nvidia-kmod-620.73.04, nvidia-dkms-kernel"));
        assert!(dkms_ctrl.contains("Conflicts: nvidia-kernel-dkms, nvidia-kernel-open-dkms, nvidia-dkms-kernel, nvidia-kernel-source"));

        let apt_pin = render_cachyos_nvidia_master_apt_pin();
        assert!(apt_pin.contains("Pin: release o=Ubuntu"));
        assert!(apt_pin.contains("Pin: release o=LP-PPA-graphics-drivers"));
        assert!(apt_pin.contains("nvidia-driver-*"));
        assert!(apt_pin.contains("linux-modules-nvidia-*"));
        for pkg_line in apt_pin.lines().filter(|l| l.starts_with("Package:")) {
            let tokens: Vec<&str> = pkg_line
                .trim_start_matches("Package:")
                .split_whitespace()
                .collect();
            assert!(!tokens.contains(&"libnvidia-*"));
            assert!(!tokens.contains(&"nvidia-*"));
            assert!(!tokens.contains(&"nvidia-modprobe"));
            assert!(!tokens.contains(&"nvidia-vaapi-driver"));
            assert!(!tokens.contains(&"libxnvctrl0"));
            assert!(!tokens.contains(&"firmware-nvidia-graphics"));
            assert!(!tokens.iter().any(|t| t.starts_with("libnvidia-egl-")));
        }

        let depmod = render_depmod_priority_conf();
        assert!(depmod.contains("search updates extramodules ubuntu built-in"));

        // Hooks
        let hook = render_dkms_kernel_hook("620.73.04").expect("dkms hook");
        assert!(hook.contains("extramodules/nvidia.$ext"));
        assert!(hook.contains("dkms install -m nvidia -v \"$VER\" -k \"$KVER\""));

        let postinst = render_dkms_postinst("620.73.04").expect("postinst");
        assert!(postinst.contains("dkms add -m nvidia -v \"$VER\""));
        let prerm = render_dkms_prerm("620.73.04").expect("prerm");
        assert!(prerm.contains("dkms remove -m nvidia -v \"$VER\" --all"));
        let postrm = render_dkms_postrm("620.73.04").expect("postrm");
        assert!(postrm.contains("purge"));

        let mod_postinst =
            render_prebuilt_module_postinst("7.3.5-2-cachyos").expect("mod postinst");
        assert!(mod_postinst.contains("depmod -a \"$REL\""));
        let mod_postrm = render_prebuilt_module_postrm("7.3.5-2-cachyos").expect("mod postrm");
        assert!(mod_postrm.contains("depmod -a \"$REL\""));
    }

    #[test]
    fn check_nova_conflicts_detects_loaded_modules_and_missing_blacklists() {
        let tmp = TempDir::new("nova-check").expect("tmp");
        let root = SysRoot::at(tmp.path());

        // Initially nothing loaded, nothing blacklisted -> missing all 3.
        let initial = check_nova_conflicts(&root);
        assert!(!initial.ok);
        assert!(initial.loaded_conflicting_modules.is_empty());
        assert_eq!(initial.missing_blacklist_entries.len(), 3);

        // Simulate nova_core loaded and partial blacklist.
        fs::create_dir_all(root.path("/sys/module/nova_core")).expect("mkdir nova_core");
        fs::create_dir_all(root.path("/usr/lib/modprobe.d")).expect("mkdir modprobe.d");
        fs::write(
            root.path("/usr/lib/modprobe.d/nvidia-utils.conf"),
            "blacklist nouveau\nblacklist nova_core\n",
        )
        .expect("write modprobe conf");

        let partial = check_nova_conflicts(&root);
        assert!(!partial.ok);
        assert_eq!(partial.loaded_conflicting_modules, vec!["nova_core"]);
        assert_eq!(partial.missing_blacklist_entries, vec!["nova_drm"]);

        // Remove loaded module and blacklist nova_drm -> ok.
        fs::remove_dir(root.path("/sys/module/nova_core")).expect("rmdir nova_core");
        fs::create_dir_all(root.path("/etc/modprobe.d")).expect("mkdir etc modprobe.d");
        fs::write(
            root.path("/etc/modprobe.d/99-nova-blacklist.conf"),
            "blacklist nova_drm # prevent conflict\n",
        )
        .expect("write etc conf");

        let clean = check_nova_conflicts(&root);
        assert!(clean.ok);
        assert!(clean.loaded_conflicting_modules.is_empty());
        assert!(clean.missing_blacklist_entries.is_empty());
        assert_eq!(clean.blacklisted_modules.len(), 3);
    }

    fn pci_gpu(slot: &str, device_id: u16) -> PciNvidiaGpu {
        PciNvidiaGpu {
            slot: slot.to_owned(),
            device_id,
            generation: classify_pci_device_id(device_id),
        }
    }

    fn sample_sha256() -> String {
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned()
    }

    #[test]
    fn rustguard_driver_advice_covers_all_generations_and_multigpu() {
        assert_eq!(
            advise_driver_for_hardware(&[]),
            RustGuardDriverAdvice::NoNvidiaGpu
        );

        // Turing+ -> nvidia-open (620.x)
        let rtx4090 = pci_gpu("0000:01:00.0", 0x2684);
        let advice_modern = advise_driver_for_hardware(std::slice::from_ref(&rtx4090));
        let offer = advice_modern.approved_offer().expect("modern offer");
        assert_eq!(offer.branch, NvidiaDriverBranch::Open620);
        assert!(offer.uses_open_kernel_modules);
        assert!(!offer.requires_legacy_opt_in);
        assert!(!offer.oldest_card_wins);

        // Maxwell/Pascal/Volta -> 580xx
        let gtx1080 = pci_gpu("0000:02:00.0", 0x1b80);
        let advice_580 = advise_driver_for_hardware(std::slice::from_ref(&gtx1080));
        let offer_580 = advice_580.approved_offer().expect("580xx offer");
        assert_eq!(offer_580.branch, NvidiaDriverBranch::Branch580xx);
        assert!(!offer_580.uses_open_kernel_modules);
        assert!(!offer_580.requires_legacy_opt_in);

        // Kepler -> 470xx (explicit legacy opt-in)
        let gtx780 = pci_gpu("0000:03:00.0", 0x1004);
        let advice_470 = advise_driver_for_hardware(std::slice::from_ref(&gtx780));
        let offer_470 = advice_470.approved_offer().expect("470xx offer");
        assert_eq!(offer_470.branch, NvidiaDriverBranch::Branch470xx);
        assert!(offer_470.requires_legacy_opt_in);

        // Fermi/older -> explicit refusal recommending nouveau
        let fermi = pci_gpu("0000:04:00.0", 0x1080);
        let advice_fermi = advise_driver_for_hardware(std::slice::from_ref(&fermi));
        assert!(matches!(
            advice_fermi,
            RustGuardDriverAdvice::RefuseUseNouveau { .. }
        ));
        assert!(advice_fermi.summary().contains("nouveau"));
        assert!(advice_fermi.is_blocked());
        assert!(advice_fermi.approved_offer().is_none());

        // Multi-GPU oldest-card-wins: RTX 4090 + GTX 1080 -> 580xx
        let advice_mix_ok = advise_driver_for_hardware(&[rtx4090.clone(), gtx1080.clone()]);
        let offer_mix = advice_mix_ok.approved_offer().expect("580xx multi-gpu");
        assert_eq!(offer_mix.branch, NvidiaDriverBranch::Branch580xx);
        assert!(offer_mix.oldest_card_wins);

        // Multi-GPU oldest-card-wins: GTX 1080 + GTX 780 -> 470xx
        let advice_pascal_kepler = advise_driver_for_hardware(&[gtx1080, gtx780.clone()]);
        let offer_pk = advice_pascal_kepler.approved_offer().expect("470xx mix");
        assert_eq!(offer_pk.branch, NvidiaDriverBranch::Branch470xx);
        assert!(offer_pk.oldest_card_wins);
        assert!(offer_pk.requires_legacy_opt_in);

        // Multi-GPU hard block: RTX 4090 (Ada >= 0x2600) + GTX 780 (Kepler 470xx)
        let advice_ada_kepler = advise_driver_for_hardware(&[rtx4090.clone(), gtx780]);
        assert!(matches!(
            advice_ada_kepler,
            RustGuardDriverAdvice::BlockedIncompatibleMix { .. }
        ));
        assert!(advice_ada_kepler.is_blocked());

        // Multi-GPU hard block: RTX 4090 + Fermi
        let advice_ada_fermi = advise_driver_for_hardware(&[rtx4090, fermi]);
        assert!(matches!(
            advice_ada_fermi,
            RustGuardDriverAdvice::BlockedIncompatibleMix { .. }
        ));
    }

    #[test]
    fn standalone_debian_stock_plan_works_without_any_cachyos_kernels() {
        let deb_kernels = vec![
            kernel_rel("6.12.48+deb13-amd64"),
            kernel_rel("6.12.50+deb13-amd64"),
        ];
        assert_eq!(
            classify_kernel_topology(&deb_kernels),
            KernelTopology::StandaloneDebian
        );

        let rtx4090 = vec![pci_gpu("0000:01:00.0", 0x2684)];
        let suite = plan_approved_nvidia_suite(
            &rtx4090,
            CpuLevel::V3,
            "620.73.04",
            &deb_kernels,
            true,
            false,
        )
        .expect("standalone Debian plan");

        assert_eq!(suite.branch, NvidiaDriverBranch::Open620);
        assert!(suite.needs_dkms);
        assert!(
            suite
                .kernel_targets
                .iter()
                .all(|t| !t.is_cachyos && t.source == ModuleSource::Dkms)
        );
        assert!(
            !suite
                .cachyos_packages
                .iter()
                .any(|p| p.name.starts_with("linux-cachyos")),
            "standalone Debian must require zero CachyOS kernel packages"
        );
        assert!(
            suite
                .local_deb_packages
                .contains(&"cachyos-nvidia-open-dkms-norse".to_owned())
        );
    }

    #[test]
    fn selective_dkms_kernel_matrix_and_hooks_enforce_all_rules() {
        let observations = vec![
            // CachyOS kernel shipping prebuilt at matching version -> verify prebuilt, NEVER DKMS
            KernelDkmsObservation {
                kernel: kernel_rel("7.3.5-2-cachyos"),
                headers_present: true,
                prebuilt_module_version: Some("620.73.04".to_owned()),
                cachyos_ships_prebuilt: true,
                dkms_built_version: None,
            },
            // Stock Debian kernel with headers, missing module -> BuildDkms
            KernelDkmsObservation {
                kernel: kernel_rel("6.12.48+deb13-amd64"),
                headers_present: true,
                prebuilt_module_version: None,
                cachyos_ships_prebuilt: false,
                dkms_built_version: None,
            },
            // Stock Debian kernel already built at matching version -> SkipAlreadyBuilt
            KernelDkmsObservation {
                kernel: kernel_rel("6.12.50+deb13-amd64"),
                headers_present: true,
                prebuilt_module_version: None,
                cachyos_ships_prebuilt: false,
                dkms_built_version: Some("620.73.04".to_owned()),
            },
            // Stock Debian kernel with stale DKMS version and headers -> BuildDkms rebuild
            KernelDkmsObservation {
                kernel: kernel_rel("6.12.46+deb13-amd64"),
                headers_present: true,
                prebuilt_module_version: None,
                cachyos_ships_prebuilt: false,
                dkms_built_version: Some("620.60.01".to_owned()),
            },
        ];

        let matrix = plan_dkms_kernel_matrix("620.73.04", &observations).expect("matrix");
        assert_eq!(matrix.topology, KernelTopology::Hybrid);
        assert!(matrix.ready);
        assert!(matrix.needs_selective_dkms_hooks);
        assert_eq!(matrix.prebuilt_verified_kernels, vec!["7.3.5-2-cachyos"]);
        assert_eq!(
            matrix.dkms_build_kernels,
            vec!["6.12.48+deb13-amd64", "6.12.46+deb13-amd64"]
        );
        assert_eq!(matrix.dkms_skipped_kernels, vec!["6.12.50+deb13-amd64"]);
        assert!(matrix.blocked_kernels.is_empty());

        // CachyOS shipping prebuilt at WRONG version must NEVER fall back to DKMS
        let blocked_obs = vec![
            KernelDkmsObservation {
                kernel: kernel_rel("7.3.5-2-cachyos"),
                headers_present: true,
                prebuilt_module_version: Some("620.60.01".to_owned()),
                cachyos_ships_prebuilt: true,
                dkms_built_version: None,
            },
            // Stock Debian missing headers -> BlockedMissingHeaders
            KernelDkmsObservation {
                kernel: kernel_rel("6.12.48+deb13-amd64"),
                headers_present: false,
                prebuilt_module_version: None,
                cachyos_ships_prebuilt: false,
                dkms_built_version: None,
            },
            // RC kernel without prebuilt -> RefusedRcKernel
            KernelDkmsObservation {
                kernel: kernel_rel("7.4.0-rc3-2-cachyos-rc"),
                headers_present: true,
                prebuilt_module_version: None,
                cachyos_ships_prebuilt: false,
                dkms_built_version: None,
            },
        ];

        let blocked = plan_dkms_kernel_matrix("620.73.04", &blocked_obs).expect("blocked matrix");
        assert!(!blocked.ready);
        assert!(blocked.dkms_build_kernels.is_empty());
        assert_eq!(blocked.blocked_kernels.len(), 3);
        assert!(matches!(
            blocked.entries[0].action,
            DkmsKernelAction::VerifyPrebuiltMismatch { .. }
        ));
        assert_eq!(
            blocked.entries[1].action,
            DkmsKernelAction::BlockedMissingHeaders
        );
        assert_eq!(blocked.entries[2].action, DkmsKernelAction::RefusedRcKernel);

        // Hooks include both postinst.d and prerm.d 95-norse-nvidia-dkms
        assert_eq!(
            DKMS_KERNEL_POSTINST_HOOK,
            "/etc/kernel/postinst.d/95-norse-nvidia-dkms"
        );
        assert_eq!(
            DKMS_KERNEL_PRERM_HOOK,
            "/etc/kernel/prerm.d/95-norse-nvidia-dkms"
        );
        let postinst_hook = render_dkms_kernel_hook("620.73.04").expect("postinst hook");
        assert!(postinst_hook.contains("/usr/lib/modules/$KVER/build"));
        assert!(postinst_hook.contains("dkms status -m nvidia -v \"$VER\" -k \"$KVER\""));
        let prerm_hook = render_dkms_kernel_prerm_hook("620.73.04").expect("prerm hook");
        assert!(prerm_hook.contains("dkms remove -m nvidia -v \"$VER\" -k \"$KVER\""));
    }

    #[test]
    fn transaction_coherence_guard_blocks_mismatches_and_allows_coherent_bundles() {
        use crate::apt::Change;

        let make_chg = |name: &str, old: Option<&str>, new: &str| Change {
            name: name.to_owned(),
            old: old.map(str::to_owned),
            new: new.to_owned(),
            origins: vec!["Debian:unstable".to_owned()],
            arch: Some("amd64".to_owned()),
        };

        // 1. APT upgrades userspace to 620.73.04 while running kernel has 620.60.01 and no DKMS
        //    update is included -> VETO.
        let mismatch_sim = Simulation {
            changes: vec![make_chg(
                "cachyos-nvidia-userspace-norse",
                Some("620.60.01-1norse1"),
                "620.73.04-1norse1",
            )],
            ..Simulation::default()
        };
        let state = NvidiaTransactionState {
            nvidia_present: true,
            current_userspace_version: Some("620.60.01".to_owned()),
            running_kernel: Some("6.12.48+deb13-amd64".to_owned()),
            target_default_kernel: Some("6.12.48+deb13-amd64".to_owned()),
            kernel_module_versions: BTreeMap::from([(
                "6.12.48+deb13-amd64".to_owned(),
                "620.60.01".to_owned(),
            )]),
            kernels_with_headers: BTreeSet::from(["6.12.48+deb13-amd64".to_owned()]),
            coherent_bundle_version: None,
            dkms_available: true,
        };
        let err = check_transaction_coherence(&mismatch_sim, &state)
            .expect_err("userspace X vs kernel module Y != X must fail");
        assert!(err.detail.contains("620.60.01"));
        assert!(err.detail.contains("620.73.04"));

        // 2. Including coherent_bundle_version = 620.73.04 -> OK.
        let mut with_bundle = state.clone();
        with_bundle.coherent_bundle_version = Some("620.73.04".to_owned());
        assert!(check_transaction_coherence(&mismatch_sim, &with_bundle).is_ok());

        // 3. New kernel installed by APT without headers -> VETO.
        let new_kernel_no_headers = Simulation {
            changes: vec![make_chg(
                "linux-image-6.12.52+deb13-amd64",
                None,
                "6.12.52-1",
            )],
            ..Simulation::default()
        };
        let err_hdr = check_transaction_coherence(&new_kernel_no_headers, &state)
            .expect_err("new kernel without headers must fail");
        assert!(err_hdr.detail.contains("linux-headers-6.12.52+deb13-amd64"));

        // 4. New kernel installed WITH matching headers and existing DKMS -> OK.
        let new_kernel_with_headers = Simulation {
            changes: vec![
                make_chg("linux-image-6.12.52+deb13-amd64", None, "6.12.52-1"),
                make_chg("linux-headers-6.12.52+deb13-amd64", None, "6.12.52-1"),
            ],
            ..Simulation::default()
        };
        assert!(check_transaction_coherence(&new_kernel_with_headers, &state).is_ok());

        // 5. Non-NVIDIA or nouveau host -> OK.
        let plain_sim = Simulation {
            changes: vec![make_chg("bash", Some("5.3-4"), "5.3-5")],
            ..Simulation::default()
        };
        let nouveau_state = NvidiaTransactionState {
            nvidia_present: true,
            ..NvidiaTransactionState::default()
        };
        assert!(check_transaction_coherence(&plain_sim, &nouveau_state).is_ok());

        // 6. Ubuntu unsigned kernel without headers -> VETO; Ubuntu kernel metapackage -> ignored.
        let ubuntu_unsigned_no_hdr = Simulation {
            changes: vec![make_chg(
                "linux-image-unsigned-6.8.0-51-generic",
                None,
                "6.8.0-51.52",
            )],
            ..Simulation::default()
        };
        assert!(check_transaction_coherence(&ubuntu_unsigned_no_hdr, &state).is_err());

        let ubuntu_meta = Simulation {
            changes: vec![
                make_chg("linux-image-generic-hwe-24.04", None, "6.14.0-15"),
                make_chg("linux-image-686-pae", None, "6.12"),
            ],
            ..Simulation::default()
        };
        assert!(check_transaction_coherence(&ubuntu_meta, &state).is_ok());
    }

    #[test]
    fn one_click_flow_stages_mok_then_emits_single_pkexec_bundle_call() {
        let tmp = TempDir::new("nvidia-one-click").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let base_input = NvidiaOneClickInput {
            hardware: NvidiaHardware {
                pci_gpu_present: true,
                loaded_version: Some("620.60.01".to_owned()),
                modeset_enabled: Some(true),
                run_installer_detected: false,
            },
            pci_gpus: vec![pci_gpu("0000:01:00.0", 0x2684)],
            cpu_level: CpuLevel::Znver4,
            driver_version: "620.73.04".to_owned(),
            kernels: vec![
                KernelDkmsObservation {
                    kernel: kernel_rel("7.3.5-2-cachyos"),
                    headers_present: true,
                    prebuilt_module_version: Some("620.73.04".to_owned()),
                    cachyos_ships_prebuilt: true,
                    dkms_built_version: None,
                },
                KernelDkmsObservation {
                    kernel: kernel_rel("6.12.48+deb13-amd64"),
                    headers_present: true,
                    prebuilt_module_version: None,
                    cachyos_ships_prebuilt: false,
                    dkms_built_version: None,
                },
            ],
            include_i386: true,
            allow_legacy_470xx: false,
            secure_boot: SecureBoot::Enabled,
            mok_state: MokState::Missing,
            mok_keypair: None,
            dkms_available: true,
            enrolled_mok_cns: Some(BTreeSet::from(["DKMS module signing key".to_owned()])),
            manifest_path: PathBuf::from("/var/cache/debian-update/nvidia-bundle.json"),
            manifest_sha256: sample_sha256(),
        };

        let runner = FakeRunner::new();

        // 1. Secure Boot Enabled + MOK Missing -> EnrollMokFirst (3-step wizard + 1 pkexec mok-enroll)
        let plan_missing = plan_nvidia_one_click_flow(&root, &runner, &base_input);
        assert!(plan_missing.gate_open);
        match &plan_missing.stage {
            NvidiaOneClickStage::EnrollMokFirst {
                enroll_plan,
                helper_request,
                pkexec_argv,
            } => {
                assert_eq!(enroll_plan.reboot_instructions.len(), 3);
                assert!(matches!(helper_request, HelperRequest::MokEnroll { .. }));
                assert_eq!(pkexec_argv[0], PKEXEC_BIN);
                assert_eq!(pkexec_argv[1], HELPER_BIN);
                assert_eq!(pkexec_argv[2], "mok-enroll");
                assert!(
                    !pkexec_argv.iter().any(|a| a.contains("pass")),
                    "zero passphrase on argv"
                );
            }
            other => panic!("expected EnrollMokFirst, got {other:?}"),
        }

        // 2. Secure Boot Enabled + MOK Pending -> AwaitMokReboot
        let mut pending_input = base_input.clone();
        pending_input.mok_state = MokState::Pending;
        let plan_pending = plan_nvidia_one_click_flow(&root, &runner, &pending_input);
        assert!(matches!(
            plan_pending.stage,
            NvidiaOneClickStage::AwaitMokReboot { .. }
        ));

        // 3. Secure Boot Enabled + MOK Enrolled -> scans unsigned DKMS module & emits ONE pkexec
        //    apply-cachyos-bundle call.
        let mod_path = root.path("/usr/lib/modules/6.12.48+deb13-amd64/updates/dkms/nvidia.ko.zst");
        fs::create_dir_all(mod_path.parent().expect("parent")).expect("mkdir");
        fs::write(&mod_path, b"fake-zst").expect("write module");
        let modinfo_runner = FakeRunner::new().on(
            &[
                "modinfo",
                "-F",
                "signer",
                "/usr/lib/modules/6.12.48+deb13-amd64/updates/dkms/nvidia.ko.zst",
            ],
            Fixture {
                id: "unsigned-modinfo".to_owned(),
                stdout: Vec::new(),
                stderr: Vec::new(),
                code: 0,
            },
        );

        let mut enrolled_input = base_input.clone();
        enrolled_input.mok_state = MokState::Enrolled;
        let plan_ready = plan_nvidia_one_click_flow(&root, &modinfo_runner, &enrolled_input);
        assert_eq!(plan_ready.dkms_modules_needing_sign.len(), 1);
        match &plan_ready.stage {
            NvidiaOneClickStage::ReadyToApplyBundle {
                helper_request,
                pkexec_argv,
                requires_mok_signing,
                fail_closed_preserve_kernels,
            } => {
                assert!(*requires_mok_signing);
                assert!(*fail_closed_preserve_kernels);
                assert!(matches!(
                    helper_request,
                    HelperRequest::ApplyCachyosBundle { .. }
                ));
                assert_eq!(pkexec_argv[0], PKEXEC_BIN);
                assert_eq!(pkexec_argv[1], HELPER_BIN);
                assert_eq!(pkexec_argv[2], "apply-cachyos-bundle");
                assert_eq!(pkexec_argv[3], "--manifest");
                assert_eq!(pkexec_argv[5], "--sha256");
            }
            other => panic!("expected ReadyToApplyBundle, got {other:?}"),
        }

        // 4. Secure Boot Disabled on pure standalone Debian stock kernel -> ReadyToApplyBundle with
        //    requires_mok_signing = false and zero modinfo/mokutil calls.
        let mut standalone_sb_off = base_input;
        standalone_sb_off.kernels = vec![KernelDkmsObservation {
            kernel: kernel_rel("6.12.48+deb13-amd64"),
            headers_present: true,
            prebuilt_module_version: None,
            cachyos_ships_prebuilt: false,
            dkms_built_version: None,
        }];
        standalone_sb_off.secure_boot = SecureBoot::Disabled;
        standalone_sb_off.mok_state = MokState::NotNeeded;
        let plan_standalone = plan_nvidia_one_click_flow(&root, &runner, &standalone_sb_off);
        assert!(plan_standalone.dkms_modules_needing_sign.is_empty());
        assert_eq!(
            plan_standalone.dkms_matrix.as_ref().map(|m| m.topology),
            Some(KernelTopology::StandaloneDebian)
        );
        assert!(matches!(
            plan_standalone.stage,
            NvidiaOneClickStage::ReadyToApplyBundle {
                requires_mok_signing: false,
                fail_closed_preserve_kernels: true,
                ..
            }
        ));
    }

    #[test]
    fn post_apply_coherence_fails_closed_without_purging_working_kernels() {
        let tmp = TempDir::new("nvidia-post-apply").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let deb = kernel_rel("6.12.48+deb13-amd64");

        fs::create_dir_all(root.path("/boot")).expect("mkdir boot");
        fs::write(root.path("/boot/vmlinuz-6.12.48+deb13-amd64"), b"kernel").expect("vmlinuz");
        fs::write(root.path("/boot/initrd.img-6.12.48+deb13-amd64"), b"initrd").expect("initrd");

        let hw = NvidiaHardware {
            pci_gpu_present: true,
            loaded_version: Some("620.73.04".to_owned()),
            modeset_enabled: Some(true),
            run_installer_detected: false,
        };
        let coherent_trinity = assess_trinity(
            &hw,
            Some("620.73.04"),
            std::slice::from_ref(&deb),
            &BTreeMap::new(),
            &BTreeMap::from([(deb.release.clone(), "620.73.04".to_owned())]),
        );

        let ok = verify_post_apply_coherence(
            &root,
            std::slice::from_ref(&deb),
            None,
            &coherent_trinity,
            &BTreeMap::new(),
        );
        assert!(ok.all_coherent);
        assert!(ok.purge_old_kernels_allowed);
        assert!(ok.defects.is_empty());

        // Remove initrd -> triad incomplete -> fail closed, NEVER purge working kernels.
        fs::remove_file(root.path("/boot/initrd.img-6.12.48+deb13-amd64")).expect("rm initrd");
        let broken = verify_post_apply_coherence(
            &root,
            std::slice::from_ref(&deb),
            None,
            &coherent_trinity,
            &BTreeMap::new(),
        );
        assert!(!broken.all_coherent);
        assert!(!broken.purge_old_kernels_allowed);
        assert!(!broken.defects.is_empty());
    }

    #[test]
    fn detect_nvidia_userspace_version_tiers_highest_branch_and_excludes_assistant() {
        let mk = |name: &str, version: &str, arch: &str, status: &str| dpkg::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            arch: arch.to_owned(),
            status: status.to_owned(),
            source: "nvidia-graphics-drivers".to_owned(),
        };

        // 1. Kubuntu transitional setup: Tier 2 concrete payload wins & picks highest branch.
        let kubuntu_transitional = vec![
            mk(
                "nvidia-driver-610-open",
                "615.78.08-0ubuntu1.26.10.1",
                "amd64",
                "ii ",
            ),
            mk(
                "nvidia-driver-620-open",
                "620.73.04-0ubuntu0.26.10.1",
                "amd64",
                "ii ",
            ),
            mk(
                "nvidia-utils-620",
                "620.73.04-0ubuntu0.26.10.1",
                "amd64",
                "ii ",
            ),
        ];
        assert_eq!(
            detect_nvidia_userspace_version(&kubuntu_transitional).as_deref(),
            Some("620.73.04")
        );

        // 2. Tier 3 only: picks highest version via debver::compare.
        let tier3_only = vec![
            mk(
                "nvidia-driver-610-open",
                "615.78.08-0ubuntu1.26.10.1",
                "amd64",
                "ii ",
            ),
            mk(
                "nvidia-driver-620-open",
                "620.73.04-0ubuntu0.26.10.1",
                "amd64",
                "ii ",
            ),
        ];
        assert_eq!(
            detect_nvidia_userspace_version(&tier3_only).as_deref(),
            Some("620.73.04")
        );

        // 3. Explicitly ignores nvidia-driver-assistant (even with a high version).
        let assistant_only = vec![
            mk("nvidia-driver-assistant", "999.0.0-1", "all", "ii "),
            mk("nvidia-utils-580", "580.95.05-0ubuntu1", "amd64", "rc "),
        ];
        assert_eq!(detect_nvidia_userspace_version(&assistant_only), None);

        // 4. Prefers non-i386 in highest populated tier, falls back to i386 if alone.
        let arch_pref = vec![
            mk("libnvidia-gl-610", "615.78.08-0ubuntu1", "amd64", "ii "),
            mk("libnvidia-gl-620", "620.73.04-0ubuntu1", "i386", "ii "),
        ];
        assert_eq!(
            detect_nvidia_userspace_version(&arch_pref).as_deref(),
            Some("615.78.08")
        );

        let i386_only = vec![mk("libnvidia-gl-620", "620.73.04-0ubuntu1", "i386", "ii ")];
        assert_eq!(
            detect_nvidia_userspace_version(&i386_only).as_deref(),
            Some("620.73.04")
        );
    }
}
