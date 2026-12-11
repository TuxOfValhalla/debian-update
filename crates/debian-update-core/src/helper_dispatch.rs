//! Execution-ready, gate-enforced dispatch state machine for `/usr/libexec/debian-update-helper`
//! (P7: D81b; `docs/PROJECT_PLAN_2.0.md` §3.4).
//!
//! Strictly pure and non-mutating: this module parses and validates helper `argv` via
//! [`crate::helper::parse_argv`], enforces domain and safety preconditions (plan-drift verification,
//! desktop/essential metapackage veto, sensitive conffile protection, unmanaged tweak conflict
//! refusal, and NVIDIA `.run` installer conflict refusal), checks [`crate::helper::verb_gate_open`],
//! emits structured [`crate::progress::Event`] records to a [`Sink`], and builds preview
//! [`PlannedCommand`] sequences without ever invoking `sudo`, running mutating commands, or writing
//! to `/etc` or `/usr`.

use crate::apt::{self, AptCheck, Removal, Simulation};
use crate::bootverify;
use crate::conffiles;
use crate::dpkg;
use crate::eac;
use crate::engine;
use crate::extrepo;
use crate::grub;
use crate::helper::{self, HelperError, HelperRequest, HelperVerb, SANITIZED_ENV};
use crate::jsonl;
use crate::kernel;
use crate::limine::{self, EspProbe};
use crate::mok;
use crate::nvidia;
use crate::plan::{self, Decision, Mode, PlanFingerprint, PlanInput};
use crate::printers::{self, PrinterManageAction};
use crate::progress::{End, Event, Note, Sink, SkipReason, Step, StepId, Summary, Warning};
use crate::refind;
use crate::runner::{Cmd, CommandRunner};
use crate::sdboot;
use crate::secureboot;
use crate::sysadmin::{self, FirewallBackend};
use crate::sysroot::SysRoot;
use crate::tweaks::{self, TweakState};
use std::fs;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Default runtime path for the helper's compact JSON-lines progress stream (D85).
pub const RUN_JSONL_PATH: &str = "/run/debian-update/run.jsonl";

/// Absolute path to `systemctl` on Debian.
pub const SYSTEMCTL_BIN: &str = "/usr/bin/systemctl";

/// Absolute path to `loginctl` on `/bin` (non-usrmerge elogind / SysVinit).
pub const BIN_LOGINCTL_BIN: &str = "/bin/loginctl";

/// Absolute path to `loginctl` on `/usr/bin` (elogind / systemd).
pub const USR_LOGINCTL_BIN: &str = "/usr/bin/loginctl";

/// Absolute path to SysVinit `shutdown`.
pub const SHUTDOWN_BIN: &str = "/sbin/shutdown";

/// Absolute path to Debian SysVinit `update-rc.d`.
pub const UPDATE_RC_D_BIN: &str = "/usr/sbin/update-rc.d";

/// Absolute path to Debian SysVinit `service`.
pub const SERVICE_BIN: &str = "/usr/sbin/service";

/// Absolute path to `usermod` on Debian.
pub const USERMOD_BIN: &str = "/usr/sbin/usermod";

/// Absolute path to `gpasswd` on Debian.
pub const GPASSWD_BIN: &str = "/usr/bin/gpasswd";

/// Absolute path to `efibootmgr` on Debian.
pub const EFIBOOTMGR_BIN: &str = "/usr/bin/efibootmgr";

/// Absolute path to `sbsign` on Debian.
pub const SBSIGN_BIN: &str = "/usr/bin/sbsign";

/// Absolute path to `sbverify` on Debian.
pub const SBVERIFY_BIN: &str = "/usr/bin/sbverify";

/// Absolute path to `update-grub` on Debian.
pub const UPDATE_GRUB_BIN: &str = "/usr/sbin/update-grub";

/// Absolute path to `findmnt` on Debian.
pub const FINDMNT_BIN: &str = "/usr/bin/findmnt";

/// Absolute path to `mount` on Debian.
pub const MOUNT_BIN: &str = "/usr/bin/mount";

/// Absolute path to `umount` on Debian.
pub const UMOUNT_BIN: &str = "/usr/bin/umount";

/// Canonical `/etc/fstab` path.
pub const FSTAB_PATH: &str = "/etc/fstab";

/// Canonical backup path created before replacing `/etc/fstab`.
pub const FSTAB_BACKUP_PATH: &str = "/etc/fstab.bak-debian-update";

/// Canonical comment marker line written directly above every managed `/etc/fstab` entry.
pub const FSTAB_MARKER_PREFIX: &str = crate::disks::FSTAB_GENERATED_MARKER;

/// Canonical UEFI `SetupMode` efivar path under `/sys/firmware/efi/efivars/`.
pub const SETUP_MODE_EFIVAR: &str =
    "/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Absolute path to `install` on Debian.
const INSTALL_BIN: &str = "/usr/bin/install";

/// Absolute path to `cp` on Debian.
const CP_BIN: &str = "/usr/bin/cp";

/// Absolute path to `mv` on Debian.
const MV_BIN: &str = "/usr/bin/mv";

/// Absolute path to `rm` on Debian.
const RM_BIN: &str = "/usr/bin/rm";

/// Serializes `events` into compact JSON Lines (one JSON object per line) via [`jsonl::encode`].
///
/// Returns an empty string when `events` is empty; otherwise every encoded event ends with `'\n'`.
pub fn format_jsonl_stream(events: &[Event]) -> String {
    let mut out = String::new();
    for event in events {
        out.push_str(&jsonl::encode(event).to_string());
        out.push('\n');
    }
    out
}

/// Read-only execution context supplied to [`dispatch_request`] and [`preview_commands`].
pub struct HelperContext<'a> {
    /// Filesystem root used for read-only inspections (`/etc`, `/proc`, `/sys`, `/var/lib/dpkg`).
    pub root: &'a SysRoot,
    /// Read-only command runner used for probes such as `apt-get -s` and `dpkg-query -W`.
    pub runner: &'a dyn CommandRunner,
    /// Optional home directory for inspecting per-user tweaks.
    pub user_home: Option<&'a Path>,
    /// Explicit test/drill preview override. Even when `true`, this module remains strictly
    /// non-mutating and only returns [`DispatchOutcome::PreviewReady`].
    pub allow_drill_override: bool,
}

/// One planned command in a helper action sequence, paired with a plain English description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedCommand {
    /// Exact command that would be executed once gates are open.
    pub cmd: Cmd,
    /// Plain descriptive English explanation of this command.
    pub description: String,
}

impl PlannedCommand {
    /// Creates a new [`PlannedCommand`].
    pub fn new(cmd: Cmd, description: impl Into<String>) -> Self {
        Self {
            cmd,
            description: description.into(),
        }
    }
}

/// Deterministic outcome of [`dispatch_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchOutcome {
    /// `argv` failed strict protocol parsing or operand validation.
    InvalidRequest {
        /// Human-readable reason why the request was rejected.
        reason: String,
    },
    /// The helper or domain gate is closed; nothing was executed.
    GateClosed {
        /// The requested helper verb.
        verb: HelperVerb,
        /// Plain English explanation that the gate is closed.
        reason: String,
    },
    /// The live APT simulation no longer matches the approved [`PlanFingerprint`].
    PlanDrifted {
        /// Plain English drift message (`"The plan changed since you looked. Look again."`).
        detail: String,
    },
    /// A domain safety precondition refused the request before execution.
    SafetyRefused {
        /// Plain English explanation of the safety refusal.
        reason: String,
    },
    /// All safety checks passed and the planned command sequence is ready for preview.
    PreviewReady {
        /// The validated helper verb.
        verb: HelperVerb,
        /// Sanitized environment variables enforced across the privileged helper boundary.
        sanitized_env: Vec<(&'static str, &'static str)>,
        /// Ordered, non-executed preview of the commands for this verb.
        commands: Vec<PlannedCommand>,
    },
}

/// Verifies a previously approved [`PlanFingerprint`] against a fresh read-only simulation using
/// [`engine::verify_before_root`].
pub fn verify_plan_fingerprint(
    approved: &PlanFingerprint,
    ctx: &HelperContext<'_>,
) -> Result<Simulation, DispatchOutcome> {
    engine::verify_before_root(approved, ctx.runner).map_err(|detail| {
        if detail.contains("changed") || detail.contains("fingerprint") {
            DispatchOutcome::PlanDrifted {
                detail: format!("The plan changed since you looked. Look again. ({detail})"),
            }
        } else {
            DispatchOutcome::SafetyRefused {
                reason: format!("Could not verify APT plan before execution: {detail}"),
            }
        }
    })
}

/// Evaluates RustGuard Stage 2 two-way distro isolation for `req` against `root`.
///
/// Enforced unconditionally on the real host root (`/`) and on any `SysRoot` carrying OS identity
/// files (`/etc/os-release`, `/etc/mx-version`, `/etc/kernelstub/configuration`, etc.). Read-only
/// diagnostic verbs (`LimineCheckHash`, `SdbootCheck`, `RefindCheck`, `ModernizeSources --assume-no`)
/// stay unconditionally open on all distributions.
pub fn enforce_distro_shield(req: &HelperRequest, root: &SysRoot) -> Result<(), String> {
    use crate::distro::{self, DistroProfile};
    use crate::shield::{self, ShieldVerdict};

    if root.base() != Path::new("/") && !distro::has_os_identity(root) {
        return Ok(());
    }

    let profile = DistroProfile::detect(root);
    let check_verdict = |verdict: ShieldVerdict| -> Result<(), String> {
        match verdict {
            ShieldVerdict::HardBlock { reason, .. } | ShieldVerdict::Hide { reason } => Err(reason),
            ShieldVerdict::Allow
            | ShieldVerdict::AllowWithNote { .. }
            | ShieldVerdict::WarnGate { .. } => Ok(()),
        }
    };
    let check_apt_verdict = |verdict: ShieldVerdict, allow_mixed: bool| -> Result<(), String> {
        match verdict {
            ShieldVerdict::HardBlock { reason, .. } | ShieldVerdict::Hide { reason } => Err(reason),
            ShieldVerdict::WarnGate {
                warn_code, reason, ..
            } if matches!(warn_code, "franken-mixed-sources" | "unknown-distro") => {
                if allow_mixed {
                    Ok(())
                } else {
                    Err(reason)
                }
            }
            ShieldVerdict::Allow
            | ShieldVerdict::AllowWithNote { .. }
            | ShieldVerdict::WarnGate { .. } => Ok(()),
        }
    };

    match req {
        // Read-only checks stay unconditionally open across all distributions.
        HelperRequest::LimineCheckHash
        | HelperRequest::SdbootCheck
        | HelperRequest::RefindCheck
        | HelperRequest::ModernizeSources { assume_no: true } => Ok(()),

        HelperRequest::ModernizeSources { assume_no: false } => {
            check_verdict(shield::evaluate_shield::<shield::AptModernizeSourcesWrite>(&profile))
        }
        HelperRequest::ApplyPlan {
            full_upgrade,
            allow_mixed_archives,
            ..
        } => {
            check_apt_verdict(
                shield::evaluate_shield::<shield::AptPlanExec>(&profile),
                *allow_mixed_archives,
            )?;
            if *full_upgrade {
                check_verdict(shield::allows_auto_full_upgrade(&profile))?;
            }
            Ok(())
        }
        HelperRequest::InstallHeldSafe {
            allow_mixed_archives,
            ..
        } => check_apt_verdict(
            shield::evaluate_shield::<shield::AptPlanExec>(&profile),
            *allow_mixed_archives,
        ),
        HelperRequest::Install {
            packages,
            allow_mixed_archives,
        } => {
            check_apt_verdict(
                shield::evaluate_shield::<shield::AptPackageMutate>(&profile),
                *allow_mixed_archives,
            )?;
            for pkg in packages {
                let base = pkg.split_once(':').map_or(pkg.as_str(), |(n, _)| n);
                if profile.kind.is_ubuntu_family()
                    && matches!(
                        base,
                        "nvidia-driver"
                            | "nvidia-open"
                            | "firmware-amd-graphics"
                            | "firmware-iwlwifi"
                            | "firmware-realtek"
                            | "firmware-misc-nonfree"
                            | "desktop-base"
                    )
                {
                    return Err(format!(
                        "Package '{base}' is Debian-only and blocked on {}.",
                        profile.kind.display_name()
                    ));
                }
                if profile.system76_scheduler_present && matches!(base, "ananicy-cpp" | "scx") {
                    check_verdict(shield::allows_curated_app(&profile, base))?;
                }
            }
            Ok(())
        }
        HelperRequest::Remove {
            allow_mixed_archives,
            ..
        } => check_apt_verdict(
            shield::evaluate_shield::<shield::AptPackageMutate>(&profile),
            *allow_mixed_archives,
        ),
        HelperRequest::InstallLocalDeb {
            deb_path,
            allow_mixed_archives,
            ..
        } => {
            check_apt_verdict(
                shield::evaluate_shield::<shield::AptPackageMutate>(&profile),
                *allow_mixed_archives,
            )?;
            validate_local_deb_name_against_profile(deb_path, &profile)
        }
        HelperRequest::NvidiaApply { .. } => {
            check_verdict(shield::evaluate_shield::<shield::DebianNvidiaApply>(&profile))
        }
        HelperRequest::ApplyCachyosBundle { .. } => check_verdict(shield::evaluate_shield::<
            shield::CachyosKernelStageAndApply,
        >(&profile)),
        HelperRequest::GrubUpdateCmdline { .. } => {
            check_verdict(shield::evaluate_shield::<shield::GrubConfigAndHookWrite>(&profile))
        }
        HelperRequest::LimineDeploy { .. }
        | HelperRequest::LimineCommit { .. }
        | HelperRequest::LimineRollbackGrub { .. }
        | HelperRequest::LimineSnapperSync { .. }
        | HelperRequest::LimineSbctlSetup { .. }
        | HelperRequest::LimineApplyConfig { .. } => {
            check_verdict(shield::evaluate_shield::<shield::LimineEspAndHookWrite>(&profile))
        }
        HelperRequest::SdbootDeploy { .. }
        | HelperRequest::SdbootApplyConfig { .. }
        | HelperRequest::SdbootSyncSnapper { .. }
        | HelperRequest::SdbootRollbackGrub => {
            check_verdict(shield::evaluate_shield::<shield::SdbootEspAndHookWrite>(&profile))
        }
        HelperRequest::RefindDeploy { .. }
        | HelperRequest::RefindApplyConfig { .. }
        | HelperRequest::RefindRollbackGrub => {
            check_verdict(shield::evaluate_shield::<shield::RefindEspAndHookWrite>(&profile))
        }
        HelperRequest::EacSetupGrub { .. }
        | HelperRequest::EacBootNext { .. }
        | HelperRequest::EacRollback { .. } => {
            if profile.init.is_systemd() {
                check_verdict(shield::evaluate_shield::<shield::EacSystemdSetupWrite>(&profile))
            } else {
                check_verdict(shield::evaluate_shield::<shield::EacNonSystemdAdapterWrite>(&profile))
            }
        }
        HelperRequest::ApplyTweak { tweak } | HelperRequest::RevertTweak { tweak } => {
            check_verdict(shield::allows_tweak(&profile, *tweak))
        }
        HelperRequest::DiskMountAdd { .. } | HelperRequest::DiskMountRemove { .. } => {
            check_verdict(shield::evaluate_shield::<shield::FstabMountWrite>(&profile))
        }
        HelperRequest::RestartServices { .. } => {
            if !profile.init.is_systemd() {
                Err(format!(
                    "systemd service restart is unavailable on {} init.",
                    profile.init.slug()
                ))
            } else {
                Ok(())
            }
        }
        _ => check_apt_verdict(
            shield::evaluate_shield::<shield::AptPlanExec>(&profile),
            false,
        ),
    }
}

/// Validates domain safety preconditions for `req` and constructs its non-mutating
/// [`PlannedCommand`] preview sequence.
pub fn preview_commands(
    req: &HelperRequest,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    if let Err(err) = helper::validate_request(req) {
        return Err(DispatchOutcome::InvalidRequest {
            reason: err.to_string(),
        });
    }
    if let Err(reason) = enforce_distro_shield(req, ctx.root) {
        return Err(DispatchOutcome::SafetyRefused { reason });
    }

    match req {
        HelperRequest::ApplyPlan {
            fingerprint_hex,
            include_flatpak,
            include_snap,
            full_upgrade,
            ..
        } => preview_apply_plan(
            fingerprint_hex,
            *include_flatpak,
            *include_snap,
            *full_upgrade,
            ctx,
        ),
        HelperRequest::Repair => Ok(vec![
            PlannedCommand::new(
                Cmd::new(dpkg::DPKG).args(["--configure", "-a"]),
                "Configure unpacked or interrupted Debian packages",
            ),
            PlannedCommand::new(
                Cmd::new(apt::APT_GET)
                    .args([
                        "--fix-broken",
                        "install",
                        "-y",
                        "-o",
                        "Dpkg::Options::=--force-confdef",
                        "-o",
                        "Dpkg::Options::=--force-confold",
                    ])
                    .env("DEBIAN_FRONTEND", "noninteractive"),
                "Repair broken APT package dependencies",
            ),
        ]),
        HelperRequest::Install { packages, .. } => Ok(vec![PlannedCommand::new(
            Cmd::new(apt::APT_GET)
                .args([
                    "install",
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "--",
                ])
                .args(packages.iter().cloned())
                .env("DEBIAN_FRONTEND", "noninteractive"),
            "Install selected Debian packages",
        )]),
        HelperRequest::Remove { packages, .. } => preview_remove_packages(packages),
        HelperRequest::RestartServices { units } => Ok(vec![PlannedCommand::new(
            Cmd::new(SYSTEMCTL_BIN)
                .args(["restart", "--"])
                .args(units.iter().cloned()),
            "Restart selected system services",
        )]),
        HelperRequest::ApplyConffile {
            base_path,
            keep_mine,
        } => preview_apply_conffile(base_path, *keep_mine),
        HelperRequest::ApplyTweak { tweak } => {
            let status = tweaks::inspect_one(ctx.root, ctx.user_home, *tweak);
            match status.state {
                TweakState::UnmanagedConflict => Err(DispatchOutcome::SafetyRefused {
                    reason: format!(
                        "Refusing to overwrite unmanaged file {} (missing marker line).",
                        status.resolved_path.display()
                    ),
                }),
                TweakState::Unreadable(msg) => Err(DispatchOutcome::SafetyRefused {
                    reason: format!("Cannot safely inspect tweak {}: {msg}", status.spec.key),
                }),
                TweakState::ActiveExternally { source } => Err(DispatchOutcome::SafetyRefused {
                    reason: format!(
                        "Tweak '{}' is already active externally ({source}); refusing duplicate drop-in.",
                        status.spec.key
                    ),
                }),
                TweakState::NotApplied | TweakState::ModifiedByUsOutdated | TweakState::Applied => {
                    Ok(vec![PlannedCommand::new(
                        Cmd::new(INSTALL_BIN).args([
                            "-D",
                            "-m",
                            "0644",
                            "--",
                            "/dev/stdin",
                            status.spec.target_path,
                        ]),
                        format!(
                            "Install managed drop-in for tweak {} at {}",
                            status.spec.key, status.spec.target_path
                        ),
                    )])
                }
            }
        }
        HelperRequest::RevertTweak { tweak } => {
            let status = tweaks::inspect_one(ctx.root, ctx.user_home, *tweak);
            match status.state {
                TweakState::UnmanagedConflict => Err(DispatchOutcome::SafetyRefused {
                    reason: format!(
                        "Refusing to remove unmanaged file {} (missing marker line).",
                        status.resolved_path.display()
                    ),
                }),
                TweakState::Unreadable(msg) => Err(DispatchOutcome::SafetyRefused {
                    reason: format!("Cannot safely inspect tweak {}: {msg}", status.spec.key),
                }),
                TweakState::ActiveExternally { source } => Err(DispatchOutcome::SafetyRefused {
                    reason: format!(
                        "Tweak '{}' is managed externally ({source}); refusing to remove unmanaged config.",
                        status.spec.key
                    ),
                }),
                TweakState::NotApplied => Err(DispatchOutcome::SafetyRefused {
                    reason: format!(
                        "Tweak {} is not currently applied at {}.",
                        status.spec.key,
                        status.resolved_path.display()
                    ),
                }),
                TweakState::Applied | TweakState::ModifiedByUsOutdated => {
                    Ok(vec![PlannedCommand::new(
                        Cmd::new(RM_BIN).args(["-f", "--", status.spec.target_path]),
                        format!(
                            "Remove managed drop-in for tweak {} at {}",
                            status.spec.key, status.spec.target_path
                        ),
                    )])
                }
            }
        }
        HelperRequest::EnableExtrepo { repo } => {
            let preview_argv = extrepo::enable_cmd_preview(repo)
                .map_err(|reason| DispatchOutcome::InvalidRequest { reason })?;
            let program = preview_argv
                .first()
                .cloned()
                .unwrap_or_else(|| extrepo::EXTREPO_BIN.to_owned());
            let args: Vec<String> = preview_argv.into_iter().skip(1).collect();
            Ok(vec![PlannedCommand::new(
                Cmd::new(program).args(args),
                format!("Enable signed external APT repository {repo} via extrepo"),
            )])
        }
        HelperRequest::KernelInstall { release_or_deb } => {
            let pkg = format!("linux-image-{release_or_deb}");
            Ok(vec![PlannedCommand::new(
                Cmd::new(apt::APT_GET)
                    .args(["install", "-y", "--", pkg.as_str()])
                    .env("DEBIAN_FRONTEND", "noninteractive"),
                format!("Install Linux kernel package for release {release_or_deb}"),
            )])
        }
        HelperRequest::KernelRemove { release } => {
            if let Some(running) = kernel::running(ctx.root)
                && running.release == *release
            {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: format!(
                        "Refusing to remove the currently running kernel release {release}."
                    ),
                });
            }
            let pkg = format!("linux-image-{release}");
            Ok(vec![PlannedCommand::new(
                Cmd::new(apt::APT_GET).args(["purge", "--", pkg.as_str()]),
                format!("Remove older Linux kernel package for release {release}"),
            )])
        }
        HelperRequest::SignMok { module_paths } => {
            let sign_bin = mok::find_sign_file(ctx.root)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| mok::KMODSIGN.to_owned());
            let commands = module_paths
                .iter()
                .map(|path| {
                    let path_str = path.to_string_lossy().into_owned();
                    PlannedCommand::new(
                        Cmd::new(sign_bin.clone()).args([
                            "sha256",
                            "/var/lib/shim-signed/mok/MOK.priv",
                            "/var/lib/shim-signed/mok/MOK.der",
                            path_str.as_str(),
                        ]),
                        format!("Sign out-of-tree kernel module {path_str}"),
                    )
                })
                .collect();
            Ok(commands)
        }
        HelperRequest::NvidiaApply { target_version } => {
            let hw = nvidia::probe_hardware(ctx.root);
            if hw.run_installer_detected {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: "Leftover files from NVIDIA's standalone .run installer were detected; remove them before installing Debian NVIDIA packages.".to_owned(),
                });
            }
            let spec = format!("nvidia-driver={target_version}");
            Ok(vec![PlannedCommand::new(
                Cmd::new(apt::APT_GET)
                    .args(["install", "-y", "--", spec.as_str()])
                    .env("DEBIAN_FRONTEND", "noninteractive"),
                format!("Install coherent NVIDIA driver version {target_version}"),
            )])
        }
        HelperRequest::ApplyCachyosBundle {
            manifest_path,
            manifest_sha256,
        } => {
            let hw = nvidia::probe_hardware(ctx.root);
            if hw.run_installer_detected {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: "Leftover files from NVIDIA's standalone .run installer were detected; remove them before applying a CachyOS kernel and NVIDIA bundle.".to_owned(),
                });
            }
            let manifest_str = manifest_path.to_string_lossy().into_owned();
            Ok(vec![PlannedCommand::new(
                Cmd::new(apt::APT_GET)
                    .args(["install", "--", manifest_str.as_str()])
                    .env("NEEDRESTART_SUSPEND", "1")
                    .env("DEBIAN_FRONTEND", "noninteractive"),
                format!(
                    "Apply verified CachyOS bundle manifest {manifest_str} (sha256 {manifest_sha256})"
                ),
            )])
        }
        HelperRequest::MokEnroll { cert_path } => {
            let cert_str = cert_path.to_string_lossy().into_owned();
            Ok(vec![PlannedCommand::new(
                Cmd::new(secureboot::MOKUTIL).args(["--import", cert_str.as_str()]),
                format!(
                    "Enroll local MOK certificate {cert_str} via mokutil (one-time password supplied on stdin only)"
                ),
            )])
        }
        HelperRequest::ApplyFirewall { profile } => {
            let status = sysadmin::inspect_firewall(ctx.root, ctx.runner);
            if status.unmanaged_rules_present {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: "Refusing to overwrite unmanaged firewall rules not created by debian-update.".to_owned(),
                });
            }
            match status.backend {
                FirewallBackend::Nftables => {
                    let mut cmds = vec![
                        PlannedCommand::new(
                            Cmd::new(sysadmin::NFT_BIN).args(["-c", "-f", sysadmin::NFTABLES_CONF]),
                            format!(
                                "Validate nftables configuration for profile '{profile}' (preserving SSH)"
                            ),
                        ),
                        PlannedCommand::new(
                            Cmd::new(sysadmin::NFT_BIN).args(["-f", sysadmin::NFTABLES_CONF]),
                            format!(
                                "Load nftables firewall ruleset for profile '{profile}' (preserving SSH)"
                            ),
                        ),
                    ];
                    if crate::distro::effective_systemd(ctx.root) {
                        cmds.push(PlannedCommand::new(
                            Cmd::new(SYSTEMCTL_BIN).args(["enable", "--now", "nftables.service"]),
                            "Enable and start nftables.service",
                        ));
                    } else {
                        cmds.push(PlannedCommand::new(
                            Cmd::new(printers::SERVICE_BIN).args(["nftables", "start"]),
                            "Start nftables service via SysVinit",
                        ));
                    }
                    Ok(cmds)
                }
                FirewallBackend::Ufw | FirewallBackend::NoneDetected => {
                    let mut cmds = vec![
                        PlannedCommand::new(
                            Cmd::new(sysadmin::UFW_BIN).args(["default", "deny", "incoming"]),
                            "Set default incoming firewall policy to deny",
                        ),
                        PlannedCommand::new(
                            Cmd::new(sysadmin::UFW_BIN).args(["default", "allow", "outgoing"]),
                            "Set default outgoing firewall policy to allow",
                        ),
                    ];
                    if status.ssh_detected {
                        for port in status.ssh_ports() {
                            let port_proto = format!("{port}/tcp");
                            cmds.push(PlannedCommand::new(
                                Cmd::new(sysadmin::UFW_BIN).args([
                                    "allow",
                                    port_proto.as_str(),
                                    "comment",
                                    "Managed by debian-update: preserve SSH",
                                ]),
                                format!("Preserve incoming SSH access ({port_proto})"),
                            ));
                        }
                    }
                    if profile == "home" {
                        cmds.push(PlannedCommand::new(
                            Cmd::new(sysadmin::UFW_BIN).args([
                                "allow",
                                "5353/udp",
                                "comment",
                                "Managed by debian-update: local mDNS discovery",
                            ]),
                            "Allow local mDNS discovery (5353/udp) for home profile",
                        ));
                    }
                    cmds.push(PlannedCommand::new(
                        Cmd::new(sysadmin::UFW_BIN).args(["--force", "enable"]),
                        format!("Enable UFW firewall with profile '{profile}'"),
                    ));
                    Ok(cmds)
                }
            }
        }
        HelperRequest::ManageGroup { user, group, add } => {
            if *add {
                Ok(vec![PlannedCommand::new(
                    Cmd::new(USERMOD_BIN).args(["-aG", group.as_str(), "--", user.as_str()]),
                    format!("Add user {user} to allowlisted group {group}"),
                )])
            } else if group == sysadmin::HardwareGroup::Sudo.group_name() {
                Err(DispatchOutcome::SafetyRefused {
                    reason: "removing a user from the 'sudo' group is blocked to prevent administrator lockout; use gpasswd -d or deluser from a verified root shell instead".to_owned(),
                })
            } else {
                Ok(vec![PlannedCommand::new(
                    Cmd::new(GPASSWD_BIN).args(["-d", user.as_str(), group.as_str()]),
                    format!("Remove user {user} from allowlisted group {group}"),
                )])
            }
        }
        HelperRequest::ModernizeSources { assume_no } => {
            if *assume_no {
                Ok(vec![PlannedCommand::new(
                    Cmd::new(bootverify::APT).args(["modernize-sources", "--assume-no"]),
                    "Preview APT sources modernization without modifying files",
                )])
            } else {
                Ok(vec![PlannedCommand::new(
                    Cmd::new(bootverify::APT)
                        .args(["modernize-sources", "--assume-yes"])
                        .env("NEEDRESTART_SUSPEND", "1"),
                    "Modernize legacy APT .list sources to deb822 .sources format",
                )])
            }
        }
        HelperRequest::InstallLocalDeb {
            deb_path, sha256, ..
        } => {
            if let Err(reason) = validate_local_deb_for_distro(deb_path, ctx.root, ctx.runner) {
                return Err(DispatchOutcome::SafetyRefused { reason });
            }
            let deb_str = deb_path.to_string_lossy().into_owned();
            Ok(vec![PlannedCommand::new(
                Cmd::new(apt::APT_GET)
                    .args(["install", "--", deb_str.as_str()])
                    .env("NEEDRESTART_SUSPEND", "1"),
                format!("Install verified local Debian package {deb_str} (sha256 {sha256})"),
            )])
        }
        HelperRequest::SetupMultilib {
            enable_i386,
            packages,
        } => {
            let mut cmds = Vec::new();
            if *enable_i386 {
                cmds.push(PlannedCommand::new(
                    Cmd::new(dpkg::DPKG).args(["--add-architecture", "i386"]),
                    "Enable 32-bit (i386) foreign architecture in dpkg",
                ));
            }
            cmds.push(PlannedCommand::new(
                Cmd::new(apt::APT_GET).arg("update"),
                "Refresh APT package indexes for i386 architecture",
            ));
            if !packages.is_empty() {
                cmds.push(PlannedCommand::new(
                    Cmd::new(apt::APT_GET)
                        .args(["install", "-y", "--"])
                        .args(packages.iter().cloned())
                        .env("DEBIAN_FRONTEND", "noninteractive"),
                    "Install allowlisted official Debian 32-bit (i386) runtime packages",
                ));
            }
            Ok(cmds)
        }
        HelperRequest::LimineDeploy {
            test_once,
            signer_mode,
        } => preview_limine_deploy(*test_once, signer_mode, ctx),
        HelperRequest::LimineCommit { kernel_version } => {
            preview_limine_commit(kernel_version.as_deref(), ctx)
        }
        HelperRequest::LimineRollbackGrub { purge_limine_dir } => {
            preview_limine_rollback_grub(*purge_limine_dir, ctx)
        }
        HelperRequest::LimineSnapperSync { depth } => preview_limine_snapper_sync(*depth, ctx),
        HelperRequest::LimineSbctlSetup { include_microsoft } => {
            preview_limine_sbctl_setup(*include_microsoft, ctx)
        }
        HelperRequest::LimineCheckHash => Ok(Vec::new()),
        HelperRequest::LimineApplyConfig { .. } => preview_limine_commit(None, ctx),
        HelperRequest::GrubUpdateCmdline { cmdline } => preview_grub_update_cmdline(cmdline, ctx),
        HelperRequest::EacSetupGrub {
            manifest_path,
            manifest_sha256,
            allow_grub_shimless,
            ack_recovery_keys,
        } => preview_eac_setup_grub(
            manifest_path,
            manifest_sha256,
            *allow_grub_shimless,
            *ack_recovery_keys,
            ctx,
        ),
        HelperRequest::EacBootNext { reboot } => preview_eac_boot_next(*reboot, ctx),
        HelperRequest::EacRollback { restore_grub_shim } => {
            preview_eac_rollback(*restore_grub_shim, ctx)
        }
        HelperRequest::DiskMountAdd {
            uuid,
            fs_type,
            mount_point,
            preset,
            timeout_secs,
            identify_as,
            ..
        } => preview_disk_mount_add(
            identify_as,
            uuid,
            fs_type,
            mount_point,
            preset,
            *timeout_secs,
            ctx,
        ),
        HelperRequest::DiskMountRemove {
            uuid,
            mount_point,
            identify_as,
        } => preview_disk_mount_remove(identify_as, uuid, mount_point, ctx),
        HelperRequest::DiskMountUnmount { mount_point } => preview_disk_mount_unmount(mount_point),
        HelperRequest::ConfigureReadonlyProbes { categories } => Ok(vec![PlannedCommand::new(
            Cmd::parsed(crate::helper::HELPER_BIN)
                .arg("configure-readonly-probes")
                .arg("--categories")
                .arg(categories),
            "Configure opt-in read-only diagnostic probe permissions",
        )]),
        HelperRequest::SdbootDeploy { profile, test_once } => {
            preview_sdboot_deploy(profile, *test_once, ctx)
        }
        HelperRequest::SdbootApplyConfig {
            config_path,
            config_sha256,
        } => preview_sdboot_apply_config(config_path, config_sha256, ctx),
        HelperRequest::SdbootSyncSnapper { depth } => preview_sdboot_sync_snapper(*depth, ctx),
        HelperRequest::SdbootCheck => Ok(Vec::new()),
        HelperRequest::SdbootRollbackGrub => preview_sdboot_rollback_grub(ctx),
        HelperRequest::RefindDeploy { test_once } => preview_refind_deploy(*test_once, ctx),
        HelperRequest::RefindApplyConfig {
            config_path,
            config_sha256,
        } => preview_refind_apply_config(config_path, config_sha256, ctx),
        HelperRequest::RefindCheck => Ok(Vec::new()),
        HelperRequest::RefindRollbackGrub => preview_refind_rollback_grub(ctx),
        HelperRequest::PrinterSetup => {
            let stack = printers::inspect_stack(ctx.root, ctx.runner);
            let is_systemd = crate::distro::effective_systemd(ctx.root);
            let cmds = printers::plan_setup_cups_for_init(&stack, is_systemd)
                .into_iter()
                .map(|cmd| {
                    let desc = if cmd.program == apt::APT_GET {
                        "Install missing Debian CUPS and driverless printing packages".to_owned()
                    } else {
                        "Enable and start CUPS, Avahi, and cups-browsed services".to_owned()
                    };
                    PlannedCommand::new(cmd, desc)
                })
                .collect();
            Ok(cmds)
        }
        HelperRequest::PrinterAdd {
            name,
            uri,
            description,
            location,
        } => {
            let cmds = printers::plan_add_printer(
                name,
                uri,
                description.as_deref(),
                location.as_deref(),
            )
            .map_err(|reason| DispatchOutcome::InvalidRequest { reason })?
            .into_iter()
            .map(|cmd| {
                PlannedCommand::new(
                    cmd,
                    format!("Add driverless CUPS printer queue {name} ({uri})"),
                )
            })
            .collect();
            Ok(cmds)
        }
        HelperRequest::PrinterManage { name, action } => {
            let Some(parsed_action) = PrinterManageAction::parse(action) else {
                return Err(DispatchOutcome::InvalidRequest {
                    reason: format!("unknown printer management action {action:?}"),
                });
            };
            let cmds = printers::plan_manage_printer(parsed_action, name)
                .map_err(|reason| DispatchOutcome::InvalidRequest { reason })?
                .into_iter()
                .map(|cmd| {
                    PlannedCommand::new(
                        cmd,
                        format!("{} ({name})", parsed_action.description()),
                    )
                })
                .collect();
            Ok(cmds)
        }
        HelperRequest::InstallHeldSafe {
            order_digest,
            with_upgrade,
            packages,
            include_flatpak,
            include_snap,
            ..
        } => preview_install_held_safe(
            order_digest,
            *with_upgrade,
            packages,
            *include_flatpak,
            *include_snap,
            ctx,
        ),
    }
}

fn preview_install_held_safe(
    order_digest: &str,
    with_upgrade: bool,
    packages: &[String],
    include_flatpak: bool,
    include_snap: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    use crate::distro::{self, DistroKind, DistroProfile};
    use crate::update_order::{
        OrderDigest, OrderExecutionMode, simulate_install_held_safe, simulate_joint_upgrade,
        validate_zero_removal_simulation,
    };

    if dpkg::interrupted(ctx.root).unwrap_or(false) {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "An interrupted dpkg run was detected; repair packages before installing held-back packages."
                .to_owned(),
        });
    }

    let distro_kind = if ctx.root.base() == Path::new("/") || distro::has_os_identity(ctx.root) {
        DistroProfile::detect(ctx.root).kind
    } else {
        DistroKind::Debian
    };

    let held_pkgs = apt::held(ctx.runner).unwrap_or_default();
    let sim = match if with_upgrade {
        simulate_joint_upgrade(ctx.runner, packages)
    } else {
        simulate_install_held_safe(ctx.runner, packages)
    } {
        AptCheck::Ok(s) => s,
        AptCheck::Failed(msg) | AptCheck::Unknown(msg) => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!("APT simulation failed during safe held-back verification: {msg}"),
            });
        }
    };

    if let Err(abort) =
        validate_zero_removal_simulation(&sim, None, packages, &held_pkgs, distro_kind)
    {
        return Err(DispatchOutcome::SafetyRefused {
            reason: abort.to_string(),
        });
    }

    let mode = if with_upgrade {
        OrderExecutionMode::UpgradeWithSafeHeld
    } else {
        OrderExecutionMode::InstallHeldSafeOnly
    };
    let sim_fp = PlanFingerprint::from_simulation(&sim);
    let actual_digest = OrderDigest::compute(distro_kind, mode, &sim_fp, packages);
    if actual_digest.as_str() != order_digest {
        return Err(DispatchOutcome::PlanDrifted {
            detail: format!(
                "The plan changed since you looked. Look again. (expected {order_digest}, got {})",
                actual_digest.as_str()
            ),
        });
    }

    let mut cmd = Cmd::new(apt::APT_GET).args([
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        "APT::Get::Remove=false",
        "-o",
        "APT::Get::Allow-Downgrades=false",
        "-o",
        "APT::Get::Allow-Change-Held-Packages=false",
    ]);
    cmd = if with_upgrade {
        cmd.args(["upgrade", "--with-new-pkgs", "--no-remove", "-y", "--"])
    } else {
        cmd.args(["install", "--no-remove", "-y", "--"])
    };
    cmd = cmd
        .args(packages.iter().cloned())
        .env("DEBIAN_FRONTEND", "noninteractive");

    let desc = if with_upgrade {
        format!(
            "Upgrade system with {} RustGuard-verified zero-removal held-back package(s)",
            packages.len()
        )
    } else {
        format!(
            "Install {} RustGuard-verified zero-removal held-back package(s)",
            packages.len()
        )
    };
    let mut cmds = vec![PlannedCommand::new(cmd, desc)];
    if include_flatpak && ctx.root.path(crate::flatpak::FLATPAK).is_file() {
        cmds.push(PlannedCommand::new(
            Cmd::new(crate::flatpak::FLATPAK)
                .args(["update", "--system", "--noninteractive", "-y"])
                .timeout(crate::flatpak::MUTATE_TIMEOUT),
            "Update system Flatpak applications and runtimes",
        ));
    }
    if include_snap
        && !crate::snap::is_nosnap_pinned(ctx.root)
        && ctx.root.path(crate::snap::SNAP).is_file()
    {
        cmds.push(PlannedCommand::new(
            Cmd::new(crate::snap::SNAP).arg("refresh"),
            "Refresh installed Snap packages",
        ));
    }
    Ok(cmds)
}

fn preview_apply_plan(
    fingerprint_hex: &str,
    include_flatpak: bool,
    include_snap: bool,
    full_upgrade: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    let upgrade_sim = match apt::simulate(ctx.runner, &apt::Action::Upgrade) {
        AptCheck::Ok(s) => s,
        AptCheck::Failed(msg) | AptCheck::Unknown(msg) => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!("APT simulation failed during plan verification: {msg}"),
            });
        }
    };

    let installed = dpkg::installed(ctx.runner).unwrap_or_default();
    let dpkg_interrupted = dpkg::interrupted(ctx.root).unwrap_or(false);
    if dpkg_interrupted {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "An interrupted dpkg run was detected; repair packages before upgrading."
                .to_owned(),
        });
    }

    let (sim, apt_subcmd_args): (Simulation, Vec<&'static str>) = if full_upgrade {
        let full_sim = match apt::simulate(ctx.runner, &apt::Action::FullUpgrade) {
            AptCheck::Ok(s) => s,
            AptCheck::Failed(msg) | AptCheck::Unknown(msg) => {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: format!(
                        "APT full-upgrade simulation failed during plan verification: {msg}"
                    ),
                });
            }
        };

        if let Err(err) = helper::verify_plan_unchanged(fingerprint_hex, &full_sim) {
            return match err {
                HelperError::PlanChanged { expected, actual } => {
                    Err(DispatchOutcome::PlanDrifted {
                        detail: format!(
                            "The plan changed since you looked. Look again. (expected {expected}, got {actual})"
                        ),
                    })
                }
                other => Err(DispatchOutcome::InvalidRequest {
                    reason: other.to_string(),
                }),
            };
        }

        let manual_pkgs = apt::manual_packages(ctx.runner).map_err(|reason| {
            DispatchOutcome::SafetyRefused {
                reason: format!(
                    "RustGuard refused safe full-upgrade because manual packages could not be verified: {reason}"
                ),
            }
        })?;
        let held_pkgs = apt::held(ctx.runner).map_err(|reason| DispatchOutcome::SafetyRefused {
            reason: format!(
                "RustGuard refused safe full-upgrade because held packages could not be verified: {reason}"
            ),
        })?;
        match plan::evaluate_safe_full_upgrade(
            &upgrade_sim,
            &full_sim,
            &manual_pkgs,
            &held_pkgs,
            &installed,
        ) {
            plan::SafeFullUpgradeVerdict::Safe { .. } => {}
            plan::SafeFullUpgradeVerdict::NotNeeded => {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: "RustGuard refused full-upgrade because no additional kept-back packages would be unlocked.".to_owned(),
                });
            }
            plan::SafeFullUpgradeVerdict::Refused { reason } => {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: format!("RustGuard refused full-upgrade: {reason}"),
                });
            }
        }
        (full_sim, vec!["full-upgrade"])
    } else {
        if let Err(err) = helper::verify_plan_unchanged(fingerprint_hex, &upgrade_sim) {
            return match err {
                HelperError::PlanChanged { expected, actual } => {
                    Err(DispatchOutcome::PlanDrifted {
                        detail: format!(
                            "The plan changed since you looked. Look again. (expected {expected}, got {actual})"
                        ),
                    })
                }
                other => Err(DispatchOutcome::InvalidRequest {
                    reason: other.to_string(),
                }),
            };
        }

        // Re-verify through engine::verify_before_root with the confirmed fingerprint.
        let approved = PlanFingerprint::from_simulation(&upgrade_sim);
        let verified_sim = verify_plan_fingerprint(&approved, ctx)?;
        (verified_sim, vec!["upgrade", "--with-new-pkgs"])
    };

    let eval = plan::evaluate(&PlanInput {
        simulation: &sim,
        installed: &installed,
        dpkg_interrupted,
        bugs: &[],
        held: &[],
        mode: if full_upgrade {
            Mode::Expert
        } else {
            Mode::Simple
        },
    });

    if eval.overall == Decision::Veto {
        let details: Vec<&str> = eval
            .findings
            .iter()
            .filter(|f| f.decision == Decision::Veto)
            .map(|f| f.summary.as_str())
            .collect();
        let reason = if details.is_empty() {
            eval.summary
        } else {
            details.join(" ")
        };
        return Err(DispatchOutcome::SafetyRefused { reason });
    }

    let mut commands = Vec::new();
    if !(sim.changes.is_empty() && sim.removals.is_empty() && (include_flatpak || include_snap)) {
        let mut apt_args = vec![
            "-y",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ];
        apt_args.extend(apt_subcmd_args);

        commands.push(PlannedCommand::new(
            Cmd::new(apt::APT_GET)
                .args(apt_args)
                .env("DEBIAN_FRONTEND", "noninteractive")
                .env("NEEDRESTART_SUSPEND", "1"),
            if full_upgrade {
                "Apply RustGuard-verified safe APT full-upgrade plan"
            } else {
                "Apply approved APT package upgrade plan"
            },
        ));
    }

    if include_flatpak && ctx.root.path(crate::flatpak::FLATPAK).is_file() {
        commands.push(PlannedCommand::new(
            Cmd::new(crate::flatpak::FLATPAK)
                .args(["update", "--system", "--noninteractive", "-y"])
                .timeout(crate::flatpak::MUTATE_TIMEOUT),
            "Update system Flatpak applications and runtimes",
        ));
    }

    if include_snap
        && !crate::snap::is_nosnap_pinned(ctx.root)
        && ctx.root.path(crate::snap::SNAP).is_file()
    {
        commands.push(PlannedCommand::new(
            Cmd::new(crate::snap::SNAP).arg("refresh"),
            "Refresh installed Snap packages",
        ));
    }

    Ok(commands)
}

fn preview_remove_packages(packages: &[String]) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    let sim = Simulation {
        removals: packages
            .iter()
            .map(|name| Removal {
                name: name.clone(),
                version: None,
                purge: false,
            })
            .collect(),
        ..Simulation::default()
    };
    let eval = plan::evaluate(&PlanInput {
        simulation: &sim,
        installed: &[],
        dpkg_interrupted: false,
        bugs: &[],
        held: &[],
        mode: Mode::Expert,
    });
    if eval.overall == Decision::Veto {
        return Err(DispatchOutcome::SafetyRefused {
            reason: eval.summary,
        });
    }

    Ok(vec![PlannedCommand::new(
        Cmd::new(apt::APT_GET)
            .args(["remove", "-y", "--"])
            .args(packages.iter().cloned())
            .env("DEBIAN_FRONTEND", "noninteractive"),
        "Remove selected Debian packages",
    )])
}

fn preview_apply_conffile(
    base_path: &Path,
    keep_mine: bool,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    if !keep_mine && conffiles::is_sensitive_path(base_path) {
        return Err(DispatchOutcome::SafetyRefused {
            reason: format!(
                "Refusing to replace sensitive configuration file {} with the package maintainer version.",
                base_path.display()
            ),
        });
    }

    let base_str = base_path.to_string_lossy().into_owned();
    let dist_str = format!("{base_str}.dpkg-dist");

    if keep_mine {
        Ok(vec![PlannedCommand::new(
            Cmd::new(RM_BIN).args(["-f", "--", dist_str.as_str()]),
            format!("Keep local configuration file {base_str} and remove {dist_str}"),
        )])
    } else {
        let backup_str = format!("{base_str}.debian-update-bak");
        Ok(vec![
            PlannedCommand::new(
                Cmd::new(CP_BIN).args(["-p", "--", base_str.as_str(), backup_str.as_str()]),
                format!("Back up local configuration file {base_str} to {backup_str}"),
            ),
            PlannedCommand::new(
                Cmd::new(MV_BIN).args(["--", dist_str.as_str(), base_str.as_str()]),
                format!("Install package maintainer configuration file {dist_str} at {base_str}"),
            ),
        ])
    }
}

fn read_esp_path_override(root: &SysRoot) -> Option<String> {
    for cfg in ["/etc/default/norse-limine", "/etc/default/limine"] {
        if let Ok(content) = fs::read_to_string(root.path(cfg)) {
            for line in content.lines().rev() {
                let line = line.trim();
                if line.starts_with('#') {
                    continue;
                }
                if let Some(val) = line.strip_prefix("ESP_PATH=") {
                    let cleaned = val.trim().trim_matches('"').trim_matches('\'');
                    if !cleaned.is_empty() {
                        return Some(cleaned.to_owned());
                    }
                }
            }
        }
    }
    None
}

fn resolve_and_validate_limine_esp(root: &SysRoot) -> Result<PathBuf, DispatchOutcome> {
    let esp_root = if let Some(override_path) = read_esp_path_override(root) {
        PathBuf::from(override_path)
    } else {
        match limine::probe_esp(root) {
            EspProbe::Present(info) => info.mount_point,
            EspProbe::CannotLook(why) => {
                return Err(DispatchOutcome::SafetyRefused { reason: why });
            }
            EspProbe::Absent => PathBuf::from("/boot/efi"),
        }
    };

    for rel in [
        limine::LIMINE_ESP_REL_DIR,
        limine::LIMINE_DEBIAN_ASSETS_REL,
        limine::LIMINE_CONF_REL,
    ] {
        let target = esp_root.join(rel);
        if let Err(err) = limine::validate_foreign_esp_isolation(&target) {
            return Err(DispatchOutcome::SafetyRefused {
                reason: err.to_string(),
            });
        }
    }
    Ok(esp_root)
}

fn check_limine_overlay_lock(root: &SysRoot) -> Result<(), DispatchOutcome> {
    if let Ok(mountinfo) = fs::read_to_string(root.path("/proc/self/mountinfo")) {
        let lock = limine::detect_booted_snapshot_or_overlay(&mountinfo, "/.snapshots");
        if let Some(reason) = lock.reason() {
            return Err(DispatchOutcome::SafetyRefused { reason });
        }
    }
    Ok(())
}

fn check_limine_shadowing_menus(root: &SysRoot, esp_root: &Path) -> Result<(), DispatchOutcome> {
    let host_esp = root.path(esp_root);
    let shadowing = limine::find_shadowing_menus(&host_esp);
    if !shadowing.is_empty() {
        let joined: Vec<String> = shadowing.iter().map(|p| p.display().to_string()).collect();
        return Err(DispatchOutcome::SafetyRefused {
            reason: format!(
                "Conflicting stray limine.conf file(s) found on ESP: {}",
                joined.join(", ")
            ),
        });
    }
    Ok(())
}

fn resolve_preview_conf_blake2b(root: &SysRoot, conf_dest: &Path) -> String {
    let host_conf = root.path(conf_dest);
    limine::blake2b_512_file(&host_conf)
        .unwrap_or_else(|_| limine::blake2b_512_hex(b"limine.conf.next"))
}

struct PreviewEspNvram {
    disk: String,
    part: String,
    limine_num: String,
    grub_num: String,
    boot_order: Vec<String>,
}

fn resolve_preview_esp_nvram(ctx: &HelperContext<'_>, esp_root: &Path) -> PreviewEspNvram {
    if !ctx.allow_drill_override {
        return PreviewEspNvram {
            disk: "<esp-disk>".to_owned(),
            part: "<esp-part>".to_owned(),
            limine_num: "<LIMINE_NUM>".to_owned(),
            grub_num: "<GRUB_NUM>".to_owned(),
            boot_order: Vec::new(),
        };
    }
    let esp_mount_str = ctx.root.path(esp_root).to_string_lossy().into_owned();
    let esp_info = ctx
        .runner
        .run(&Cmd::new(FINDMNT_BIN).args(["-nr", "-o", "SOURCE", "--target", esp_mount_str.as_str()]))
        .ok()
        .filter(|o| o.success())
        .and_then(|o| {
            let text = o.stdout_text();
            let dev = text
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(str::trim)
                .map(|s| s.split('[').next().unwrap_or(s))?
                .to_owned();
            if !dev.starts_with("/dev/") || dev.contains(char::is_whitespace) {
                return None;
            }
            ctx.runner
                .run(&Cmd::new("/usr/bin/lsblk").args(["-nr", "-o", "PKNAME,PARTN,PARTUUID", dev.as_str()]))
                .ok()
                .filter(|lo| lo.success())
                .and_then(|lo| eac::parse_lsblk_esp_info(&lo.stdout_text()))
        });

    let partuuid = esp_info.as_ref().and_then(|e| e.partuuid.as_deref());
    let efibootmgr_text = ctx
        .runner
        .run(&Cmd::new(EFIBOOTMGR_BIN).arg("-v"))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or_default();

    let limine_num = limine::find_limine_bootnum_for_esp(&efibootmgr_text, partuuid)
        .unwrap_or_else(|| "<LIMINE_NUM>".to_owned());
    let grub_num = limine::find_grub_bootnum_for_esp(&efibootmgr_text, partuuid)
        .unwrap_or_else(|| "<GRUB_NUM>".to_owned());
    let boot_order = limine::parse_boot_order(&efibootmgr_text);

    PreviewEspNvram {
        disk: esp_info
            .as_ref()
            .map(|e| e.disk.clone())
            .unwrap_or_else(|| "<esp-disk>".to_owned()),
        part: esp_info
            .as_ref()
            .map(|e| e.part.clone())
            .unwrap_or_else(|| "<esp-part>".to_owned()),
        limine_num,
        grub_num,
        boot_order,
    }
}

fn preview_limine_deploy(
    test_once: bool,
    signer_mode: &str,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    check_limine_overlay_lock(ctx.root)?;
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    check_limine_shadowing_menus(ctx.root, &esp_root)?;

    let efi_rel = match signer_mode {
        "shim-mok" => limine::LIMINE_SHIM_SECOND_STAGE_REL,
        _ => limine::LIMINE_EFI_REL,
    };
    let efi_dest = esp_root.join(efi_rel);
    let conf_dest = esp_root.join(limine::LIMINE_CONF_REL);
    let assets_dir = esp_root.join(limine::LIMINE_DEBIAN_ASSETS_REL);
    let stage_dir = esp_root
        .join(limine::LIMINE_ESP_REL_DIR)
        .join(format!("{}preview", limine::STAGE_PREFIX));
    let efi_name = efi_dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("limine_x64.efi");
    let staged_enrolled = stage_dir.join(format!("{efi_name}.enrolled"));
    let staged_signed = stage_dir.join(format!("{efi_name}.signed"));

    for dest in [
        &efi_dest,
        &conf_dest,
        &assets_dir,
        &stage_dir,
        &staged_enrolled,
        &staged_signed,
    ] {
        if let Err(err) = limine::validate_foreign_esp_isolation(dest) {
            return Err(DispatchOutcome::SafetyRefused {
                reason: err.to_string(),
            });
        }
    }

    let conf_digest = resolve_preview_conf_blake2b(ctx.root, &conf_dest);
    let efi_str = efi_dest.to_string_lossy().into_owned();
    let conf_str = conf_dest.to_string_lossy().into_owned();
    let assets_str = assets_dir.to_string_lossy().into_owned();
    let stage_str = stage_dir.to_string_lossy().into_owned();
    let enrolled_str = staged_enrolled.to_string_lossy().into_owned();
    let signed_str = staged_signed.to_string_lossy().into_owned();

    let mut cmds = vec![
        PlannedCommand::new(
            Cmd::new(INSTALL_BIN).args(["-d", "-m", "0755", "--", assets_str.as_str()]),
            format!("Create isolated Norse Limine ESP directory {assets_str}"),
        ),
        PlannedCommand::new(
            Cmd::new(INSTALL_BIN).args(["-d", "-m", "0755", "--", stage_str.as_str()]),
            format!("Create atomic Limine staging directory {stage_str}"),
        ),
        PlannedCommand::new(
            Cmd::new(INSTALL_BIN).args([
                "-m",
                "0644",
                "--",
                limine::CLEAN_LIMINE_EFI,
                enrolled_str.as_str(),
            ]),
            format!("Stage clean unenrolled Limine EFI binary into {enrolled_str}"),
        ),
        PlannedCommand::new(
            Cmd::new(limine::CLEAN_LIMINE_BIN).args([
                "enroll-config",
                enrolled_str.as_str(),
                conf_digest.as_str(),
            ]),
            format!("Enroll 128-hex BLAKE2b-512 digest of {conf_str} into staged {enrolled_str}"),
        ),
    ];

    let swap_src = match signer_mode {
        "shim-mok" => {
            cmds.push(PlannedCommand::new(
                Cmd::new(SBSIGN_BIN).args([
                    "--key",
                    "/var/lib/dkms/mok.key",
                    "--cert",
                    "/var/lib/dkms/mok.pem",
                    "--output",
                    signed_str.as_str(),
                    enrolled_str.as_str(),
                ]),
                format!(
                    "Sign staged Limine EFI binary {enrolled_str} into {signed_str} with local MOK (non-in-place)"
                ),
            ));
            cmds.push(PlannedCommand::new(
                Cmd::new(SBVERIFY_BIN).args(["--list", signed_str.as_str()]),
                format!("Verify PE signature on staged Limine EFI binary {signed_str}"),
            ));
            signed_str.as_str()
        }
        "sbctl" => {
            let sign_args = ["sign", "-o", signed_str.as_str(), enrolled_str.as_str()];
            if let Err(err) = limine::reject_forbidden_signer_argv(&sign_args) {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: err.to_string(),
                });
            }
            cmds.push(PlannedCommand::new(
                Cmd::new(limine::SBCTL_BIN).args(sign_args),
                format!(
                    "Sign staged Limine EFI binary {enrolled_str} into {signed_str} with sbctl (non-in-place)"
                ),
            ));
            cmds.push(PlannedCommand::new(
                Cmd::new(SBVERIFY_BIN).args(["--list", signed_str.as_str()]),
                format!("Verify PE signature on staged Limine EFI binary {signed_str}"),
            ));
            signed_str.as_str()
        }
        _ => enrolled_str.as_str(),
    };

    cmds.push(PlannedCommand::new(
        Cmd::new(MV_BIN).args(["-f", "--", swap_src, efi_str.as_str()]),
        format!("Atomically swap verified staged Limine EFI binary into {efi_str}"),
    ));

    let nvram = resolve_preview_esp_nvram(ctx, &esp_root);
    let nvram_loader = if signer_mode == "shim-mok" {
        r"\EFI\limine\shimx64.efi"
    } else {
        r"\EFI\limine\limine_x64.efi"
    };
    cmds.push(PlannedCommand::new(
        Cmd::new(EFIBOOTMGR_BIN).args([
            "--create-only",
            "--disk",
            nvram.disk.as_str(),
            "--part",
            nvram.part.as_str(),
            "--label",
            limine::LIMINE_UEFI_LABEL,
            "--loader",
            nvram_loader,
        ]),
        format!(
            "Register UEFI NVRAM boot entry for Debian Limine ({nvram_loader}) with --create-only (GRUB BootOrder untouched)"
        ),
    ));

    if test_once {
        cmds.push(PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).args(["--bootnext", nvram.limine_num.as_str()]),
            "Schedule one-time Limine trial boot via UEFI BootNext without altering BootOrder",
        ));
    } else {
        cmds.push(PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).arg("--delete-bootnext"),
            "Clear one-time UEFI BootNext after confirmed Limine boot",
        ));
        let desired_order = limine::compute_limine_first_boot_order(
            &nvram.boot_order,
            nvram.limine_num.as_str(),
            Some(nvram.grub_num.as_str()),
        );
        cmds.push(PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).args(["--bootorder", desired_order.as_str()]),
            "Set Limine as #1 UEFI BootOrder entry while keeping Debian GRUB as #2 fallback",
        ));
    }

    Ok(cmds)
}

fn preview_limine_commit(
    kernel_version: Option<&str>,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    check_limine_overlay_lock(ctx.root)?;
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    check_limine_shadowing_menus(ctx.root, &esp_root)?;

    let efi_dest = esp_root.join(limine::LIMINE_EFI_REL);
    let conf_dest = esp_root.join(limine::LIMINE_CONF_REL);
    let staged_efi = esp_root
        .join(limine::LIMINE_ESP_REL_DIR)
        .join(format!("{}preview", limine::STAGE_PREFIX))
        .join("limine_x64.efi.enrolled");
    for dest in [&efi_dest, &conf_dest, &staged_efi] {
        if let Err(err) = limine::validate_foreign_esp_isolation(dest) {
            return Err(DispatchOutcome::SafetyRefused {
                reason: err.to_string(),
            });
        }
    }

    let conf_digest = resolve_preview_conf_blake2b(ctx.root, &conf_dest);
    let efi_str = efi_dest.to_string_lossy().into_owned();
    let staged_str = staged_efi.to_string_lossy().into_owned();
    let desc = match kernel_version {
        Some(kver) => format!(
            "Atomically commit and enroll 128-hex BLAKE2b-512 config digest for kernel {kver} into {efi_str}"
        ),
        None => format!(
            "Atomically commit and enroll 128-hex BLAKE2b-512 config digest into {efi_str}"
        ),
    };

    Ok(vec![PlannedCommand::new(
        Cmd::new(limine::CLEAN_LIMINE_BIN).args([
            "enroll-config",
            staged_str.as_str(),
            conf_digest.as_str(),
        ]),
        desc,
    )])
}

fn preview_limine_rollback_grub(
    purge_limine_dir: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    let limine_dir = esp_root.join(limine::LIMINE_ESP_REL_DIR);
    if let Err(err) = limine::validate_foreign_esp_isolation(&limine_dir) {
        return Err(DispatchOutcome::SafetyRefused {
            reason: err.to_string(),
        });
    }

    let nvram = resolve_preview_esp_nvram(ctx, &esp_root);
    let grub_first =
        limine::compute_grub_first_boot_order(&nvram.boot_order, nvram.grub_num.as_str());
    let mut cmds = vec![PlannedCommand::new(
        Cmd::new(EFIBOOTMGR_BIN).args(["--bootorder", grub_first.as_str()]),
        "Restore Debian GRUB as first UEFI BootOrder entry without modifying EFI/debian or /boot/grub",
    )];

    if purge_limine_dir {
        let dir_str = limine_dir.to_string_lossy().into_owned();
        cmds.push(PlannedCommand::new(
            Cmd::new(RM_BIN).args(["-rf", "--", dir_str.as_str()]),
            format!("Remove isolated Norse Limine ESP directory {dir_str}"),
        ));
    }

    Ok(cmds)
}

fn preview_limine_snapper_sync(
    depth: u8,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    check_limine_overlay_lock(ctx.root)?;
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    check_limine_shadowing_menus(ctx.root, &esp_root)?;

    let efi_dest = esp_root.join(limine::LIMINE_EFI_REL);
    let conf_dest = esp_root.join(limine::LIMINE_CONF_REL);
    let staged_efi = esp_root
        .join(limine::LIMINE_ESP_REL_DIR)
        .join(format!("{}preview", limine::STAGE_PREFIX))
        .join("limine_x64.efi.enrolled");
    for dest in [&efi_dest, &conf_dest, &staged_efi] {
        if let Err(err) = limine::validate_foreign_esp_isolation(dest) {
            return Err(DispatchOutcome::SafetyRefused {
                reason: err.to_string(),
            });
        }
    }

    let conf_digest = resolve_preview_conf_blake2b(ctx.root, &conf_dest);
    let efi_str = efi_dest.to_string_lossy().into_owned();
    let conf_str = conf_dest.to_string_lossy().into_owned();
    let staged_str = staged_efi.to_string_lossy().into_owned();
    Ok(vec![PlannedCommand::new(
        Cmd::new(limine::CLEAN_LIMINE_BIN).args([
            "enroll-config",
            staged_str.as_str(),
            conf_digest.as_str(),
        ]),
        format!(
            "Synchronize up to {depth} Btrfs Snapper snapshot entries into {conf_str} and re-enroll 128-hex digest into {efi_str}"
        ),
    )])
}

fn preview_limine_sbctl_setup(
    include_microsoft: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    if !include_microsoft {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "--microsoft is unconditionally mandatory for sbctl key enrollment to prevent Option ROM lockout".to_owned(),
        });
    }

    if !ctx.root.path("/sys/firmware/efi").exists() {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "System is not booted in UEFI mode (/sys/firmware/efi absent); refusing sbctl setup.".to_owned(),
        });
    }

    let setup_mode_bytes = fs::read(ctx.root.path(SETUP_MODE_EFIVAR)).ok();
    let in_setup_mode = setup_mode_bytes
        .as_deref()
        .is_some_and(limine::parse_setup_mode_efivar);
    if !in_setup_mode {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "UEFI firmware is not in Setup Mode (SetupMode != 1); clear Secure Boot keys in firmware settings first.".to_owned(),
        });
    }

    let mut enroll_args = vec!["enroll-keys", "--microsoft", "--custom"];
    if !eac::board_omits_firmware_builtin(ctx.root) {
        enroll_args.push("--firmware-builtin");
    }
    if let Err(err) = limine::reject_forbidden_signer_argv(&enroll_args) {
        return Err(DispatchOutcome::SafetyRefused {
            reason: err.to_string(),
        });
    }

    let mut cmds = vec![PlannedCommand::new(
        Cmd::new(INSTALL_BIN).args([
            "-d",
            "-m",
            "0700",
            "--",
            "/var/lib/debian-update/secureboot",
        ]),
        "Create root-only backup directory for existing UEFI Secure Boot variables",
    )];

    if !ctx.root.path("/var/lib/sbctl/keys/db/db.key").exists() {
        cmds.push(PlannedCommand::new(
            Cmd::new(limine::SBCTL_BIN).arg("create-keys"),
            "Create custom sbctl Secure Boot keypair",
        ));
    }

    cmds.push(PlannedCommand::new(
        Cmd::new(limine::SBCTL_BIN).args(enroll_args),
        "Enroll custom sbctl Secure Boot keys including mandatory Microsoft UEFI CA and custom EAC CA",
    ));

    Ok(cmds)
}

fn preview_grub_update_cmdline(
    cmdline: &str,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    let tokens = grub::parse_and_validate_cmdline(cmdline)
        .map_err(|reason| DispatchOutcome::InvalidRequest { reason })?;
    let _ = grub::render_cmdline_drop_in(&tokens)
        .map_err(|reason| DispatchOutcome::InvalidRequest { reason })?;

    for dir in ["/etc", "/etc/default", grub::DROP_IN_DIR] {
        let host_dir = ctx.root.path(dir);
        match fs::symlink_metadata(&host_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: format!("Refusing symlink directory at {dir}."),
                });
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: format!("Expected a real directory at {dir}."),
                });
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(DispatchOutcome::SafetyRefused {
                    reason: format!("Cannot inspect {dir}: {err}"),
                });
            }
        }
    }

    let drop_in_host = ctx.root.path(grub::CMDLINE_DROP_IN_PATH);
    match fs::symlink_metadata(&drop_in_host) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!(
                    "Refusing symlink drop-in at {}.",
                    grub::CMDLINE_DROP_IN_PATH
                ),
            });
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!("Expected a regular file at {}.", grub::CMDLINE_DROP_IN_PATH),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!("Cannot inspect {}: {err}", grub::CMDLINE_DROP_IN_PATH),
            });
        }
    }

    Ok(vec![PlannedCommand::new(
        Cmd::new(UPDATE_GRUB_BIN),
        format!(
            "Atomically write {} drop-in, regenerate GRUB menu via {}, and verify bootability with audit_boot",
            grub::CMDLINE_DROP_IN_PATH,
            UPDATE_GRUB_BIN
        ),
    )])
}

fn preview_eac_setup_grub(
    manifest_path: &Path,
    manifest_sha256: &str,
    allow_grub_shimless: bool,
    ack_recovery_keys: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    let profile = crate::distro::DistroProfile::detect(ctx.root);
    if allow_grub_shimless
        && (profile.boot_governance == crate::distro::BootGovernance::UbuntuCanonicalShim
            || profile.kind.is_ubuntu_family())
    {
        return Err(DispatchOutcome::SafetyRefused {
            reason: format!(
                "Refusing shimless GRUB mode (--bootloader-id=debian) on {} to protect EFI/ubuntu/shimx64.efi.",
                profile.kind.display_name()
            ),
        });
    }
    let hw = nvidia::probe_hardware(ctx.root);
    if hw.run_installer_detected {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "Leftover files from NVIDIA's standalone .run installer were detected; remove them before setting up EAC Linux v2.".to_owned(),
        });
    }
    if !ctx.root.path("/sys/firmware/efi").exists() {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "System is not booted in UEFI mode (/sys/firmware/efi absent); EAC Linux v2 requires UEFI Secure Boot.".to_owned(),
        });
    }

    let uefi_label = eac::eac_uefi_label_for_distro(profile.kind);
    let manifest_str = manifest_path.to_string_lossy().into_owned();
    let mut cmds = vec![
        PlannedCommand::new(
            Cmd::new(apt::APT_GET)
                .args(["install", "-y", "--allow-downgrades", "--", manifest_str.as_str()])
                .env("NEEDRESTART_SUSPEND", "1")
                .env("DEBIAN_FRONTEND", "noninteractive"),
            format!(
                "Apply verified CachyOS EAC + NVIDIA bundle manifest {manifest_str} (sha256 {manifest_sha256}; zero MOK/sbctl signatures on EAC binaries; recovery_ack={ack_recovery_keys})"
            ),
        ),
        PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).args([
                "--create-only",
                "--disk",
                "<esp-disk>",
                "--part",
                "<esp-part>",
                "--label",
                uefi_label,
                "--loader",
                r"\EFI\cachyos-eac\systemd-bootx64.efi",
            ]),
            format!(
                "Register isolated {uefi_label} systemd-boot UEFI entry on /boot/efi without changing default GRUB BootOrder"
            ),
        ),
    ];

    if allow_grub_shimless {
        cmds.push(PlannedCommand::new(
            Cmd::new("/usr/sbin/grub-install").args([
                "--target=x86_64-efi",
                "--efi-directory=/boot/efi",
                "--bootloader-id=debian",
                "--disable-shim-lock",
                "--no-uefi-secure-boot",
                "--no-nvram",
            ]),
            "Optional: configure GRUB shimless mode (signed with user sbctl key, never touching EAC binaries)",
        ));
    }

    Ok(cmds)
}

/// Resolves the reboot command for the host init system:
/// - On `systemd` (`/run/systemd/system` is a directory): `/usr/bin/systemctl reboot`
/// - On non-systemd: prefer `/bin/loginctl reboot` or `/usr/bin/loginctl reboot` (`elogind`),
///   falling back to `/sbin/shutdown -r now`.
#[must_use]
pub fn resolve_eac_reboot_cmd(root: &SysRoot) -> Cmd {
    if root.path("/run/systemd/system").is_dir() {
        return Cmd::new(SYSTEMCTL_BIN).arg("reboot");
    }
    if root.path(BIN_LOGINCTL_BIN).is_file() {
        return Cmd::new(BIN_LOGINCTL_BIN).arg("reboot");
    }
    if root.path(USR_LOGINCTL_BIN).is_file() {
        return Cmd::new(USR_LOGINCTL_BIN).arg("reboot");
    }
    Cmd::new(SHUTDOWN_BIN).args(["-r", "now"])
}

fn preview_eac_boot_next(
    reboot: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    if !ctx.root.path("/sys/firmware/efi").exists() {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "System is not booted in UEFI mode (/sys/firmware/efi absent); cannot arm UEFI BootNext.".to_owned(),
        });
    }
    let mut cmds = vec![PlannedCommand::new(
        Cmd::new(EFIBOOTMGR_BIN).args(["--quiet", "--bootnext", "XXXX"]),
        "Resolve CachyOS EAC UEFI boot entry and arm one-time BootNext without altering default BootOrder",
    )];
    if reboot {
        cmds.push(PlannedCommand::new(
            resolve_eac_reboot_cmd(ctx.root),
            "Reboot once into CachyOS EAC Linux v2 mode",
        ));
    }
    Ok(cmds)
}

fn preview_eac_rollback(
    restore_grub_shim: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    if let Some(running) = kernel::running(ctx.root)
        && eac::is_eac_kernel_release(&running.release)
    {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "Cannot remove EAC setup while booted into the CachyOS EAC kernel. Reboot into a regular kernel first.".to_owned(),
        });
    }
    if restore_grub_shim {
        let profile = crate::distro::DistroProfile::detect(ctx.root);
        if profile.boot_governance == crate::distro::BootGovernance::UbuntuCanonicalShim
            || profile.kind.is_ubuntu_family()
        {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!(
                    "Refusing Debian grub-install --bootloader-id=debian on {} to protect EFI/ubuntu/shimx64.efi.",
                    profile.kind.display_name()
                ),
            });
        }
    }
    let mut cmds = vec![
        PlannedCommand::new(
            Cmd::new(RM_BIN).args([
                "-rf",
                "--",
                "/boot/efi/EFI/cachyos-eac",
                eac::EAC_INITRAMFS_HOOK_PATH,
                eac::EAC_GRUB_ORDER_DROPIN_PATH,
            ]),
            "Remove isolated CachyOS EAC ESP artifacts, initramfs hook, and GRUB ordering drop-in (UEFI keys preserved)",
        ),
        PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).args(["--quiet", "--delete-bootnum", "--bootnum", "XXXX"]),
            "Delete the CachyOS EAC UEFI NVRAM entry",
        ),
    ];
    let installed_pkgs = dpkg::installed(ctx.runner).unwrap_or_default();
    let mut eac_pkgs: Vec<String> = installed_pkgs
        .into_iter()
        .filter(|p| {
            p.is_installed()
                && (p.name == crate::cachyos_mirror::NORSE_EAC_RUNTIME_DEB_NAME
                    || eac::is_eac_kernel_release(&p.name))
        })
        .map(|p| p.name)
        .collect();
    eac_pkgs.sort();
    eac_pkgs.dedup();
    if !eac_pkgs.is_empty() {
        cmds.push(PlannedCommand::new(
            Cmd::new(apt::APT_GET)
                .args([
                    "purge",
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "--",
                ])
                .args(eac_pkgs)
                .env("DEBIAN_FRONTEND", "noninteractive"),
            "Purge installed CachyOS EAC kernel and runtime packages",
        ));
        if ctx.root.path(UPDATE_GRUB_BIN).is_file() {
            cmds.push(PlannedCommand::new(
                Cmd::new(UPDATE_GRUB_BIN),
                "Regenerate GRUB configuration after CachyOS EAC removal",
            ));
        }
    }
    if restore_grub_shim {
        cmds.push(PlannedCommand::new(
            Cmd::new("/usr/sbin/grub-install").args([
                "--target=x86_64-efi",
                "--efi-directory=/boot/efi",
                "--bootloader-id=debian",
                "--uefi-secure-boot",
                "--no-nvram",
            ]),
            "Restore standard Debian Shim + GRUB UEFI Secure Boot loader",
        ));
    }
    Ok(cmds)
}

static LOCAL_DEB_INSPECT_SEQ: AtomicU64 = AtomicU64::new(0);

struct LocalDebInspectDir(PathBuf);

impl Drop for LocalDebInspectDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_exempt_cachyos_deb_pkg(pkg: &str) -> bool {
    pkg.starts_with("linux-image-")
        || pkg.starts_with("linux-headers-")
        || pkg.starts_with("cachyos-nvidia-")
        || matches!(
            pkg,
            "norse-cachyos-eac-runtime" | "cachyos-ananicy-rules-norse" | "scx-scheds-norse"
        )
}

fn is_cachyos_app_repack(pkg: &str, ver: &str, desc: &str) -> bool {
    if is_exempt_cachyos_deb_pkg(pkg) {
        return false;
    }
    let desc_lower = desc.to_ascii_lowercase();
    pkg.contains("cachyos")
        || ver.contains("cachyos")
        || desc_lower.contains("repackaged locally from verified cachyos")
        || desc_lower.contains("repackaged from cachyos")
        || desc_lower.contains("from verified cachyos archive")
        || desc_lower.contains("(cachyos)")
}

fn validate_local_deb_name_against_profile(
    deb_path: &Path,
    profile: &crate::distro::DistroProfile,
) -> Result<(), String> {
    let file_name = deb_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let pkg_guess = file_name
        .split('_')
        .next()
        .unwrap_or(&file_name)
        .strip_suffix(".deb")
        .unwrap_or_else(|| file_name.split('_').next().unwrap_or(&file_name));

    if profile.system76_scheduler_present
        && matches!(
            pkg_guess,
            "scx-scheds-norse" | "cachyos-ananicy-rules-norse"
        )
    {
        return Err(format!(
            "{} runs system76-scheduler; installing '{}' causes competing process scheduler policies.",
            profile.kind.display_name(),
            pkg_guess
        ));
    }

    let is_sid = profile.kind == crate::distro::DistroKind::Debian
        && profile.base == crate::distro::DebianBase::Sid;
    if !is_sid
        && !is_exempt_cachyos_deb_pkg(pkg_guess)
        && (pkg_guess.contains("cachyos")
            || file_name.contains("+cachyos")
            || file_name.contains(".cachyos")
            || file_name.contains("-cachyos"))
    {
        return Err(format!(
            "Arch/CachyOS repack '{}' is blocked outside Debian Sid (host is {} {}).",
            file_name,
            profile.kind.display_name(),
            profile.base.slug()
        ));
    }
    Ok(())
}

fn has_ar_deb_magic(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok() && &magic == b"!<arch>\n"
}

fn scan_extracted_deb_elf_glibc(
    extract_root: &Path,
    host_glibc: crate::distro::GlibcVersion,
) -> Result<(), String> {
    const MAX_FILES: usize = 4096;
    const MAX_ELF_BYTES: u64 = 64 * 1024 * 1024;
    let mut visited = 0usize;
    let mut stack = vec![extract_root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_FILES {
                return Ok(());
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() || meta.len() < 64 || meta.len() > MAX_ELF_BYTES {
                continue;
            }
            let Ok(mut f) = fs::File::open(&path) else {
                continue;
            };
            let mut hdr = [0u8; 5];
            if f.read_exact(&mut hdr).is_err() || &hdr[0..4] != b"\x7fELF" || hdr[4] != 2 {
                continue;
            }
            drop(f);
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let rel = path
                .strip_prefix(extract_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            if let Ok(audit) = crate::shield::ElfBinaryAudit::from_elf64_bytes(rel, &bytes, true)
                && let Some(req_glibc) = audit.max_required_glibc
                && req_glibc > host_glibc
            {
                return Err(format!(
                    "Local .deb binary '{}' requires GLIBC_{}, exceeding host libc.so.6 maximum GLIBC_{}.",
                    audit.name, req_glibc, host_glibc
                ));
            }
        }
    }
    Ok(())
}

/// Validates a staged local `.deb` against the host `DistroProfile` (system76-scheduler conflicts,
/// Arch/CachyOS app repacks outside Debian Sid, and ELF64 `GLIBC_*` ABI compatibility).
pub fn validate_local_deb_for_distro(
    deb_path: &Path,
    root: &SysRoot,
    runner: &dyn CommandRunner,
) -> Result<(), String> {
    use crate::distro::{self, DistroProfile};

    let has_identity = root.base() == Path::new("/") || distro::has_os_identity(root);
    let profile = DistroProfile::detect(root);
    if has_identity {
        validate_local_deb_name_against_profile(deb_path, &profile)?;
    }

    if !deb_path.is_file() || !has_ar_deb_magic(deb_path) {
        return Ok(());
    }

    let deb_str = deb_path.to_string_lossy().into_owned();
    if has_identity {
        let info_cmd = Cmd::new(crate::footprint::DPKG_DEB).args([
            "-f",
            "--",
            deb_str.as_str(),
            "Package",
            "Version",
            "Description",
        ]);
        if let Ok(out) = runner.run(&info_cmd)
            && out.success()
        {
            let text = out.stdout_text();
            let mut pkg = "";
            let mut ver = "";
            let mut desc = String::new();
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("Package:") {
                    pkg = v.trim();
                } else if let Some(v) = line.strip_prefix("Version:") {
                    ver = v.trim();
                } else if let Some(v) = line.strip_prefix("Description:") {
                    desc.push_str(v.trim());
                } else if line.starts_with(' ') {
                    desc.push(' ');
                    desc.push_str(line.trim());
                }
            }
            if !pkg.is_empty() {
                if profile.system76_scheduler_present
                    && matches!(pkg, "scx-scheds-norse" | "cachyos-ananicy-rules-norse")
                {
                    return Err(format!(
                        "{} runs system76-scheduler; installing '{}' causes competing process scheduler policies.",
                        profile.kind.display_name(),
                        pkg
                    ));
                }
                let is_sid = profile.kind == distro::DistroKind::Debian
                    && profile.base == distro::DebianBase::Sid;
                if !is_sid && is_cachyos_app_repack(pkg, ver, &desc) {
                    return Err(format!(
                        "Arch/CachyOS repack '{}' ({}) is blocked outside Debian Sid (host is {} {}).",
                        pkg,
                        ver,
                        profile.kind.display_name(),
                        profile.base.slug()
                    ));
                }
            }
        }
    }

    if let Some(host_glibc) = profile.abi.max_glibc_amd64 {
        let seq = LOCAL_DEB_INSPECT_SEQ.fetch_add(1, Ordering::Relaxed);
        let inspect_dir = std::env::temp_dir().join(format!(
            "debian-update-deb-abi-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&inspect_dir);
        if fs::DirBuilder::new()
            .mode(0o700)
            .create(&inspect_dir)
            .is_ok()
        {
            let _guard = LocalDebInspectDir(inspect_dir.clone());
            let dir_str = inspect_dir.to_string_lossy().into_owned();
            let extract_cmd = Cmd::new(crate::footprint::DPKG_DEB).args([
                "-x",
                "--",
                deb_str.as_str(),
                dir_str.as_str(),
            ]);
            if let Ok(out) = runner.run(&extract_cmd)
                && out.success()
            {
                scan_extracted_deb_elf_glibc(&inspect_dir, host_glibc)?;
            }
        }
    }

    Ok(())
}

fn check_fstab_path_safety(root: &SysRoot) -> Result<(), DispatchOutcome> {
    let etc_host = root.path("/etc");
    match fs::symlink_metadata(&etc_host) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: "Refusing symlink directory at /etc.".to_owned(),
            });
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: "Expected a real directory at /etc.".to_owned(),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!("Cannot inspect /etc: {err}"),
            });
        }
    }

    let fstab_host = root.path(FSTAB_PATH);
    match fs::symlink_metadata(&fstab_host) {
        Ok(meta) if meta.file_type().is_symlink() => Err(DispatchOutcome::SafetyRefused {
            reason: format!("Refusing symlink at {FSTAB_PATH}."),
        }),
        Ok(meta) if !meta.file_type().is_file() => Err(DispatchOutcome::SafetyRefused {
            reason: format!("Expected a regular file at {FSTAB_PATH}."),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(DispatchOutcome::SafetyRefused {
            reason: format!("Cannot inspect {FSTAB_PATH}: {err}"),
        }),
    }
}

fn preview_disk_mount_add(
    identify_as: &str,
    uuid: &str,
    fs_type: &str,
    mount_point: &Path,
    preset: &str,
    timeout_secs: u8,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    check_fstab_path_safety(ctx.root)?;

    let mp_host = ctx.root.path(mount_point);
    match fs::symlink_metadata(&mp_host) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!("Refusing symlink mount point {}.", mount_point.display()),
            });
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!(
                    "Mount point {} exists and is not a directory.",
                    mount_point.display()
                ),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(DispatchOutcome::SafetyRefused {
                reason: format!("Cannot inspect mount point {}: {err}", mount_point.display()),
            });
        }
    }

    let spec = crate::disks::DeviceIdKind::parse(identify_as)
        .unwrap_or(crate::disks::DeviceIdKind::Uuid)
        .format_fstab_spec(uuid);
    let mp_str = mount_point.to_string_lossy().into_owned();
    let mut cmds = vec![PlannedCommand::new(
        Cmd::new(FINDMNT_BIN).args(["--verify", "--tab-file", "/etc/fstab.norse-tmp", mp_str.as_str()]),
        format!(
            "Stage managed {fs_type} mount {spec} at {mp_str} (preset={preset}, timeout={timeout_secs}s) and verify with findmnt"
        ),
    )];
    if crate::distro::effective_systemd(ctx.root) {
        cmds.push(PlannedCommand::new(
            Cmd::new(SYSTEMCTL_BIN).arg("daemon-reload"),
            "Reload systemd units generated from /etc/fstab",
        ));
    }
    cmds.push(PlannedCommand::new(
        Cmd::new(MOUNT_BIN).arg(mp_str.as_str()),
        format!("Mount {mp_str} and roll back /etc/fstab from backup on any failure"),
    ));
    Ok(cmds)
}

fn preview_disk_mount_remove(
    identify_as: &str,
    uuid: &str,
    mount_point: &Path,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    check_fstab_path_safety(ctx.root)?;
    let spec = crate::disks::DeviceIdKind::parse(identify_as)
        .unwrap_or(crate::disks::DeviceIdKind::Uuid)
        .format_fstab_spec(uuid);
    let mp_str = mount_point.to_string_lossy().into_owned();
    let mut cmds = vec![
        PlannedCommand::new(
            Cmd::new(UMOUNT_BIN).args(["--", mp_str.as_str()]),
            format!("Unmount {mp_str} if currently mounted"),
        ),
        PlannedCommand::new(
            Cmd::new(FINDMNT_BIN).args(["--verify", "--tab-file", "/etc/fstab.norse-tmp"]),
            format!(
                "Remove managed /etc/fstab entry for {spec} at {mp_str} and verify with findmnt"
            ),
        ),
    ];
    if crate::distro::effective_systemd(ctx.root) {
        cmds.push(PlannedCommand::new(
            Cmd::new(SYSTEMCTL_BIN).arg("daemon-reload"),
            "Reload systemd units after updating /etc/fstab",
        ));
    }
    Ok(cmds)
}

fn preview_disk_mount_unmount(mount_point: &Path) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    let mp_str = mount_point.to_string_lossy().into_owned();
    Ok(vec![PlannedCommand::new(
        Cmd::new(UMOUNT_BIN).args(["--", mp_str.as_str()]),
        format!("Unmount data filesystem at {mp_str}"),
    )])
}

fn preview_sdboot_deploy(
    profile: &str,
    test_once: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    if !ctx.root.path("/sys/firmware/efi").exists() {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "System is not booted in UEFI mode (/sys/firmware/efi absent); refusing systemd-boot deployment.".to_owned(),
        });
    }
    check_limine_overlay_lock(ctx.root)?;
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    let sdboot_dir = esp_root.join(sdboot::SDBOOT_ESP_DIR_REL);
    if let Err(reason) = sdboot::validate_sdboot_esp_isolation(&sdboot_dir) {
        return Err(DispatchOutcome::SafetyRefused { reason });
    }
    let efi_loader = if profile == "standard" {
        r"\EFI\norse-sdboot\shimx64.efi"
    } else {
        r"\EFI\norse-sdboot\systemd-bootx64.efi"
    };
    let mut cmds = vec![PlannedCommand::new(
        Cmd::new(EFIBOOTMGR_BIN).args([
            "--create-only",
            "--disk",
            "<esp-disk>",
            "--part",
            "<esp-part>",
            "--label",
            sdboot::SDBOOT_UEFI_LABEL,
            "--loader",
            efi_loader,
        ]),
        format!(
            "Deploy unified systemd-boot ({profile}) into {} and register UEFI NVRAM entry",
            sdboot_dir.display()
        ),
    )];
    if test_once {
        cmds.push(PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).args(["--bootnext", "XXXX"]),
            "Schedule one-time systemd-boot trial boot via UEFI BootNext without altering BootOrder",
        ));
    } else {
        cmds.push(PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).args(["--bootorder", "XXXX,YYYY"]),
            "Set Norse systemd-boot as #1 UEFI BootOrder entry while keeping Debian GRUB as #2 fallback",
        ));
    }
    Ok(cmds)
}

fn preview_sdboot_apply_config(
    config_path: &Path,
    config_sha256: &str,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    check_limine_overlay_lock(ctx.root)?;
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    let loader_conf = esp_root.join(sdboot::SDBOOT_LOADER_CONF_REL);
    if let Err(reason) = sdboot::validate_sdboot_esp_isolation(&loader_conf) {
        return Err(DispatchOutcome::SafetyRefused { reason });
    }
    let cfg_str = config_path.to_string_lossy().into_owned();
    Ok(vec![PlannedCommand::new(
        Cmd::parsed(crate::helper::HELPER_BIN)
            .arg("sdboot-apply-config")
            .arg("--config-path")
            .arg(&cfg_str)
            .arg("--config-sha256")
            .arg(config_sha256),
        format!(
            "Apply SHA-256-verified systemd-boot config {cfg_str} to {}, /etc/kernel/cmdline, and BLS entries",
            loader_conf.display()
        ),
    )])
}

fn preview_sdboot_sync_snapper(
    depth: u8,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    check_limine_overlay_lock(ctx.root)?;
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    let entries_dir = esp_root.join(sdboot::SDBOOT_ENTRIES_DIR_REL);
    if let Err(reason) = sdboot::validate_sdboot_esp_isolation(&entries_dir) {
        return Err(DispatchOutcome::SafetyRefused { reason });
    }
    Ok(vec![PlannedCommand::new(
        Cmd::parsed(crate::helper::HELPER_BIN)
            .arg("sdboot-sync-snapper")
            .arg("--depth")
            .arg(depth.to_string()),
        format!(
            "Synchronize up to {depth} Btrfs Snapper BLS snapshot entries into {}",
            entries_dir.display()
        ),
    )])
}

fn preview_sdboot_rollback_grub(
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    let nvram = resolve_preview_esp_nvram(ctx, &esp_root);
    let grub_first =
        limine::compute_grub_first_boot_order(&nvram.boot_order, nvram.grub_num.as_str());
    Ok(vec![PlannedCommand::new(
        Cmd::new(EFIBOOTMGR_BIN).args(["--bootorder", grub_first.as_str()]),
        "Restore Debian GRUB as first UEFI BootOrder entry and disable Norse systemd-boot hooks without touching EFI/debian",
    )])
}

fn preview_refind_deploy(
    test_once: bool,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    if !ctx.root.path("/sys/firmware/efi").exists() {
        return Err(DispatchOutcome::SafetyRefused {
            reason: "System is not booted in UEFI mode (/sys/firmware/efi absent); refusing rEFInd deployment.".to_owned(),
        });
    }
    check_limine_overlay_lock(ctx.root)?;
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    let refind_dir = esp_root.join(refind::REFIND_ESP_DIR_REL);
    if let Err(reason) = refind::validate_refind_esp_isolation(&refind_dir) {
        return Err(DispatchOutcome::SafetyRefused { reason });
    }
    let mut cmds = vec![PlannedCommand::new(
        Cmd::new(EFIBOOTMGR_BIN).args([
            "--create-only",
            "--disk",
            "<esp-disk>",
            "--part",
            "<esp-part>",
            "--label",
            refind::REFIND_UEFI_LABEL,
            "--loader",
            r"\EFI\refind\refind_x64.efi",
        ]),
        format!(
            "Deploy rEFInd into {} and register UEFI NVRAM entry",
            refind_dir.display()
        ),
    )];
    if test_once {
        cmds.push(PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).args(["--bootnext", "XXXX"]),
            "Schedule one-time rEFInd trial boot via UEFI BootNext without altering BootOrder",
        ));
    } else {
        cmds.push(PlannedCommand::new(
            Cmd::new(EFIBOOTMGR_BIN).args(["--bootorder", "XXXX,YYYY"]),
            "Set rEFInd as #1 UEFI BootOrder entry while keeping Debian GRUB as #2 fallback",
        ));
    }
    Ok(cmds)
}

fn preview_refind_apply_config(
    config_path: &Path,
    config_sha256: &str,
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    check_limine_overlay_lock(ctx.root)?;
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    let dropin_path = esp_root.join(refind::REFIND_DROPIN_REL);
    if let Err(reason) = refind::validate_refind_esp_isolation(&dropin_path) {
        return Err(DispatchOutcome::SafetyRefused { reason });
    }
    let cfg_str = config_path.to_string_lossy().into_owned();
    Ok(vec![PlannedCommand::new(
        Cmd::parsed(crate::helper::HELPER_BIN)
            .arg("refind-apply-config")
            .arg("--config-path")
            .arg(&cfg_str)
            .arg("--config-sha256")
            .arg(config_sha256),
        format!(
            "Apply SHA-256-verified rEFInd config {cfg_str} to {} and ensure include in refind.conf",
            dropin_path.display()
        ),
    )])
}

fn preview_refind_rollback_grub(
    ctx: &HelperContext<'_>,
) -> Result<Vec<PlannedCommand>, DispatchOutcome> {
    let esp_root = resolve_and_validate_limine_esp(ctx.root)?;
    let nvram = resolve_preview_esp_nvram(ctx, &esp_root);
    let grub_first =
        limine::compute_grub_first_boot_order(&nvram.boot_order, nvram.grub_num.as_str());
    Ok(vec![PlannedCommand::new(
        Cmd::new(EFIBOOTMGR_BIN).args(["--bootorder", grub_first.as_str()]),
        "Restore Debian GRUB as first UEFI BootOrder entry from rEFInd without touching EFI/debian",
    )])
}

fn step_for_request(req: &HelperRequest) -> Step {
    match req {
        HelperRequest::RestartServices { units } => Step::RestartServices { count: units.len() },
        HelperRequest::Install { packages, .. }
        | HelperRequest::Remove { packages, .. }
        | HelperRequest::SetupMultilib { packages, .. } => Step::Apt {
            packages: packages.len(),
        },
        _ => Step::Apt { packages: 0 },
    }
}

/// Dispatches a raw helper `argv` slice through strict parsing, domain safety preconditions, gate
/// enforcement, and structured [`progress::Event`] emission.
///
/// Strictly non-mutating: when the domain gate is closed (the default), emits clean skip/finish
/// events and returns [`DispatchOutcome::GateClosed`]; when `ctx.allow_drill_override` is enabled
/// for preview/testing, emits [`Note::DrillOpen`] and returns [`DispatchOutcome::PreviewReady`].
pub fn dispatch_request(
    argv: &[String],
    ctx: &HelperContext<'_>,
    sink: &mut dyn Sink,
) -> DispatchOutcome {
    sink.event(&Event::RunStarted);

    // Step A: Parse and strictly validate argv.
    let req = match helper::parse_argv(argv) {
        Ok(req) => req,
        Err(err) => {
            sink.event(&Event::RunFinished(Summary {
                end: End::NothingChanged,
                done: 0,
                failed: 1,
                skipped: 0,
            }));
            return DispatchOutcome::InvalidRequest {
                reason: err.to_string(),
            };
        }
    };

    let verb = req.verb();

    // Step B: Enforce domain safety preconditions and build the command preview.
    let commands = match preview_commands(&req, ctx) {
        Ok(cmds) => cmds,
        Err(outcome) => {
            if matches!(outcome, DispatchOutcome::PlanDrifted { .. }) {
                sink.event(&Event::Warning {
                    step: None,
                    warning: Warning::PlanChanged,
                });
            }
            sink.event(&Event::RunFinished(Summary {
                end: End::NothingChanged,
                done: 0,
                failed: 1,
                skipped: 0,
            }));
            return outcome;
        }
    };

    // Step C: Enforce helper and domain execution gates.
    let gate_open = helper::verb_gate_open(verb) || ctx.allow_drill_override;
    if !gate_open {
        sink.event(&Event::StepSkipped {
            id: StepId(1),
            step: step_for_request(&req),
            reason: SkipReason::GateClosed,
        });
        sink.event(&Event::RunFinished(Summary {
            end: End::NothingChanged,
            done: 0,
            failed: 0,
            skipped: 1,
        }));
        return DispatchOutcome::GateClosed {
            verb,
            reason: format!(
                "Execution gate for helper verb {} is closed; no system changes were made.",
                verb.as_str()
            ),
        };
    }

    sink.event(&Event::Note {
        step: None,
        note: Note::DrillOpen,
    });
    sink.event(&Event::RunFinished(Summary {
        end: End::NothingChanged,
        done: 0,
        failed: 0,
        skipped: 0,
    }));

    DispatchOutcome::PreviewReady {
        verb,
        sanitized_env: SANITIZED_ENV.to_vec(),
        commands,
    }
}

/// Non-mutating dry-run / preview entrypoint for `/usr/libexec/debian-update-helper`.
///
/// Validates `argv`, enforces domain safety preconditions, checks helper and domain gates, and
/// emits structured [`Event`] records to `sink` without ever mutating the system.
pub fn dispatch_preview(
    argv: &[String],
    ctx: &HelperContext<'_>,
    sink: &mut dyn Sink,
) -> DispatchOutcome {
    dispatch_request(argv, ctx, sink)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::RecordingSink;
    use crate::testkit::fixtures::Fixture;
    use crate::testkit::{FakeRunner, TempDir};
    use crate::tweaks::TweakId;
    use std::fs;
    use std::path::PathBuf;

    fn fixture_ok(stdout: &str) -> Fixture {
        Fixture {
            id: "synthetic".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            code: 0,
        }
    }

    fn clean_upgrade_sim_text() -> &'static str {
        "Reading package lists...\n\
         Building dependency tree...\n\
         1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n\
         Inst curl [8.10.0-1] (8.11.0-1 Debian:unstable [amd64])\n\
         Conf curl (8.11.0-1 Debian:unstable [amd64])\n"
    }

    fn clean_upgrade_fingerprint() -> PlanFingerprint {
        let fake = FakeRunner::new().on(
            &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
            fixture_ok(clean_upgrade_sim_text()),
        );
        let AptCheck::Ok(sim) = apt::simulate(&fake, &apt::Action::Upgrade) else {
            panic!("expected valid simulation");
        };
        PlanFingerprint::from_simulation(&sim)
    }

    fn argv_of(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn invalid_argv_flag_smuggling_and_traversal_return_invalid_request() {
        let tmp = TempDir::new("dispatch-invalid").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: false,
        };

        let bad_cases = vec![
            argv_of(&[]),
            argv_of(&["not-a-verb"]),
            argv_of(&["install", "--", "-y"]),
            argv_of(&["install", "--", "--force-yes"]),
            argv_of(&["restart-services", "--", "../ssh.service"]),
            argv_of(&[
                "apply-conffile",
                "--choice",
                "keep-mine",
                "--",
                "/etc/../shadow",
            ]),
            argv_of(&["enable-extrepo", "--repo", "-flag"]),
        ];

        for argv in bad_cases {
            let mut sink = RecordingSink::new();
            let outcome = dispatch_request(&argv, &ctx, &mut sink);
            assert!(
                matches!(outcome, DispatchOutcome::InvalidRequest { .. }),
                "expected InvalidRequest for {argv:?}, got {outcome:?}"
            );
            assert!(
                matches!(sink.events.last(), Some(Event::RunFinished(_))),
                "expected RunFinished event for {argv:?}"
            );
        }
        assert!(
            fake.calls().is_empty(),
            "invalid requests must make zero runner calls"
        );
    }

    #[test]
    fn open_gate_default_returns_preview_ready_with_zero_mutating_calls() {
        let tmp = TempDir::new("dispatch-gate-open").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: false,
        };

        let mut sink = RecordingSink::new();
        let outcome = dispatch_request(
            &argv_of(&["restart-services", "--", "ssh.service"]),
            &ctx,
            &mut sink,
        );

        assert!(matches!(
            outcome,
            DispatchOutcome::PreviewReady {
                verb: HelperVerb::RestartServices,
                ..
            }
        ));
        assert!(
            fake.calls().is_empty(),
            "preview dispatch must execute zero commands"
        );
        assert!(matches!(
            sink.events.last(),
            Some(Event::RunFinished(Summary {
                end: End::NothingChanged,
                done: 0,
                failed: 0,
                skipped: 0,
            }))
        ));
    }

    #[test]
    fn apply_plan_detects_plan_drift_and_emits_plan_changed_warning() {
        let tmp = TempDir::new("dispatch-drift").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new().on(
            &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
            fixture_ok(clean_upgrade_sim_text()),
        );
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        let stale_fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut sink = RecordingSink::new();
        let outcome = dispatch_request(
            &argv_of(&["apply-plan", "--fingerprint", stale_fp]),
            &ctx,
            &mut sink,
        );

        match outcome {
            DispatchOutcome::PlanDrifted { detail } => {
                assert!(
                    detail.contains("The plan changed since you looked. Look again."),
                    "unexpected drift message: {detail}"
                );
            }
            other => panic!("expected PlanDrifted, got {other:?}"),
        }
        assert!(sink.events.iter().any(|e| matches!(
            e,
            Event::Warning {
                warning: Warning::PlanChanged,
                ..
            }
        )));
    }

    #[test]
    fn apply_plan_vetoes_desktop_metapackage_removal() {
        let tmp = TempDir::new("dispatch-veto").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let veto_sim_text = "\
The following packages will be REMOVED:
  kde-plasma-desktop task-kde-desktop
0 upgraded, 0 newly installed, 2 to remove and 0 not upgraded.
Remv kde-plasma-desktop [5:162]
Remv task-kde-desktop [3.80]
";
        let fake = FakeRunner::new()
            .on(
                &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                fixture_ok(veto_sim_text),
            )
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                fixture_ok("kde-plasma-desktop\t5:162\tamd64\tii \tmeta-kde\n"),
            );
        let AptCheck::Ok(sim) = apt::simulate(&fake, &apt::Action::Upgrade) else {
            panic!("expected valid veto simulation");
        };
        let fp = PlanFingerprint::from_simulation(&sim);

        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };
        let mut sink = RecordingSink::new();
        let outcome = dispatch_request(
            &argv_of(&["apply-plan", "--fingerprint", fp.as_str()]),
            &ctx,
            &mut sink,
        );

        assert!(
            matches!(outcome, DispatchOutcome::SafetyRefused { .. }),
            "expected SafetyRefused for desktop metapackage removal, got {outcome:?}"
        );
    }

    #[test]
    fn apply_conffile_refuses_take_new_on_sensitive_paths() {
        let tmp = TempDir::new("dispatch-conffile-sensitive").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        for path in ["/etc/shadow", "/etc/sudoers", "/etc/pam.d/common-auth"] {
            let mut sink = RecordingSink::new();
            let outcome = dispatch_request(
                &argv_of(&["apply-conffile", "--choice", "take-maintainer", "--", path]),
                &ctx,
                &mut sink,
            );
            assert!(
                matches!(outcome, DispatchOutcome::SafetyRefused { .. }),
                "expected SafetyRefused for take-maintainer on {path}, got {outcome:?}"
            );
        }

        // keep-mine on /etc/shadow is safe (does not overwrite the active file).
        let mut sink = RecordingSink::new();
        let keep_outcome = dispatch_request(
            &argv_of(&[
                "apply-conffile",
                "--choice",
                "keep-mine",
                "--",
                "/etc/shadow",
            ]),
            &ctx,
            &mut sink,
        );
        assert!(matches!(keep_outcome, DispatchOutcome::PreviewReady { .. }));
    }

    #[test]
    fn apply_tweak_and_revert_tweak_refuse_unmanaged_conflict() {
        let tmp = TempDir::new("dispatch-tweak-conflict").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let spec = tweaks::spec(TweakId::TcpBbr);
        let conflict_path = root.path(spec.target_path);
        fs::create_dir_all(conflict_path.parent().expect("parent dir")).expect("mkdir");
        fs::write(&conflict_path, "net.core.default_qdisc = fq_codel\n").expect("write conflict");

        let fake = FakeRunner::new();
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        let mut sink = RecordingSink::new();
        let apply_outcome = dispatch_request(
            &argv_of(&["apply-tweak", "--tweak", spec.key]),
            &ctx,
            &mut sink,
        );
        assert!(matches!(
            apply_outcome,
            DispatchOutcome::SafetyRefused { .. }
        ));

        let mut sink2 = RecordingSink::new();
        let revert_outcome = dispatch_request(
            &argv_of(&["revert-tweak", "--tweak", spec.key]),
            &ctx,
            &mut sink2,
        );
        assert!(matches!(
            revert_outcome,
            DispatchOutcome::SafetyRefused { .. }
        ));
    }

    #[test]
    fn nvidia_apply_refuses_when_run_installer_leftovers_exist() {
        let tmp = TempDir::new("dispatch-nvidia-run").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let uninstaller = root.path(nvidia::NVIDIA_RUN_UNINSTALLER);
        fs::create_dir_all(uninstaller.parent().expect("parent dir")).expect("mkdir");
        fs::write(&uninstaller, "#!/bin/sh\n").expect("write uninstaller");

        let fake = FakeRunner::new();
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        let mut sink = RecordingSink::new();
        let outcome = dispatch_request(
            &argv_of(&["nvidia-apply", "--version", "550.144.03-1"]),
            &ctx,
            &mut sink,
        );

        assert!(matches!(outcome, DispatchOutcome::SafetyRefused { .. }));
    }

    #[test]
    fn preview_mode_builds_expected_commands_for_core_verbs() {
        let tmp = TempDir::new("dispatch-preview").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fp = clean_upgrade_fingerprint();
        let fake = FakeRunner::new()
            .on(
                &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                fixture_ok(clean_upgrade_sim_text()),
            )
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                fixture_ok("curl\t8.10.0-1\tamd64\tii \tcurl\n"),
            );
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        // 1. ApplyPlan with --include-flatpak + --include-snap runs unified APT + Flatpak + Snap when binaries exist.
        fs::create_dir_all(root.path("/usr/bin")).expect("mkdir usr/bin");
        fs::write(root.path(crate::flatpak::FLATPAK), b"elf").expect("write flatpak");
        fs::write(root.path(crate::snap::SNAP), b"elf").expect("write snap");

        let mut sink = RecordingSink::new();
        let plan_out = dispatch_request(
            &argv_of(&[
                "apply-plan",
                "--fingerprint",
                fp.as_str(),
                "--include-flatpak",
                "--include-snap",
            ]),
            &ctx,
            &mut sink,
        );
        match plan_out {
            DispatchOutcome::PreviewReady {
                verb,
                sanitized_env,
                commands,
            } => {
                assert_eq!(verb, HelperVerb::ApplyPlan);
                assert_eq!(sanitized_env, SANITIZED_ENV.to_vec());
                assert_eq!(commands.len(), 3);
                assert_eq!(commands[0].cmd.program, apt::APT_GET);
                assert_eq!(
                    commands[0].cmd.args,
                    vec![
                        "-y",
                        "-o",
                        "Dpkg::Options::=--force-confdef",
                        "-o",
                        "Dpkg::Options::=--force-confold",
                        "upgrade",
                        "--with-new-pkgs",
                    ]
                );
                assert_eq!(
                    commands[0].cmd.env_value("DEBIAN_FRONTEND"),
                    Some("noninteractive")
                );
                assert_eq!(commands[0].cmd.env_value("NEEDRESTART_SUSPEND"), Some("1"));
                assert_eq!(commands[1].cmd.program, crate::flatpak::FLATPAK);
                assert_eq!(
                    commands[1].cmd.args,
                    vec!["update", "--system", "--noninteractive", "-y"]
                );
                assert_eq!(commands[2].cmd.program, crate::snap::SNAP);
                assert_eq!(commands[2].cmd.args, vec!["refresh"]);
            }
            other => panic!("expected PreviewReady for ApplyPlan, got {other:?}"),
        }
        assert!(sink.events.iter().any(|e| matches!(
            e,
            Event::Note {
                note: Note::DrillOpen,
                ..
            }
        )));

        // 1b. Linux Mint nosnap.pref suppresses Snap even when --include-snap and /usr/bin/snap exist.
        fs::create_dir_all(root.path("/etc/apt/preferences.d")).expect("mkdir preferences.d");
        fs::write(
            root.path(crate::snap::NOSNAP_PREF_PATH),
            "Package: snapd\nPin: release a=*\nPin-Priority: -10\n",
        )
        .expect("write nosnap.pref");
        let mut sink_nosnap = RecordingSink::new();
        match dispatch_request(
            &argv_of(&[
                "apply-plan",
                "--fingerprint",
                fp.as_str(),
                "--include-flatpak",
                "--include-snap",
            ]),
            &ctx,
            &mut sink_nosnap,
        ) {
            DispatchOutcome::PreviewReady { commands, .. } => {
                assert_eq!(commands.len(), 2);
                assert_eq!(commands[0].cmd.program, apt::APT_GET);
                assert_eq!(commands[1].cmd.program, crate::flatpak::FLATPAK);
            }
            other => panic!("expected PreviewReady with nosnap.pref, got {other:?}"),
        }
        fs::remove_file(root.path(crate::snap::NOSNAP_PREF_PATH)).expect("rm nosnap.pref");

        // 1c. Empty APT simulation with --include-flatpak + --include-snap skips apt-get.
        let empty_sim_text = "Reading package lists...\nBuilding dependency tree...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n";
        let empty_sim = apt::parse_simulation(empty_sim_text).expect("parse empty sim");
        let empty_fp = PlanFingerprint::from_simulation(&empty_sim).as_str().to_owned();
        let empty_fake = FakeRunner::new()
            .on(
                &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                fixture_ok(empty_sim_text),
            )
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                fixture_ok("curl\t8.10.0-1\tamd64\tii \tcurl\n"),
            );
        let empty_ctx = HelperContext {
            root: &root,
            runner: &empty_fake,
            user_home: None,
            allow_drill_override: true,
        };
        let mut sink_empty = RecordingSink::new();
        match dispatch_request(
            &argv_of(&[
                "apply-plan",
                "--fingerprint",
                empty_fp.as_str(),
                "--include-flatpak",
                "--include-snap",
            ]),
            &empty_ctx,
            &mut sink_empty,
        ) {
            DispatchOutcome::PreviewReady { commands, .. } => {
                assert_eq!(commands.len(), 2);
                assert!(!commands.iter().any(|c| c.cmd.program == apt::APT_GET));
                assert_eq!(commands[0].cmd.program, crate::flatpak::FLATPAK);
                assert_eq!(commands[1].cmd.program, crate::snap::SNAP);
            }
            other => panic!("expected PreviewReady for non-APT ApplyPlan, got {other:?}"),
        }

        // 2. RestartServices
        let mut sink = RecordingSink::new();
        let svc_out = dispatch_request(
            &argv_of(&["restart-services", "--", "ssh.service", "cron.service"]),
            &ctx,
            &mut sink,
        );
        match svc_out {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::RestartServices);
                assert_eq!(commands.len(), 1);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![
                        SYSTEMCTL_BIN,
                        "restart",
                        "--",
                        "ssh.service",
                        "cron.service"
                    ]
                );
            }
            other => panic!("expected PreviewReady for RestartServices, got {other:?}"),
        }

        // 3. EnableExtrepo
        let mut sink = RecordingSink::new();
        let ext_out = dispatch_request(
            &argv_of(&["enable-extrepo", "--repo", "mozilla"]),
            &ctx,
            &mut sink,
        );
        match ext_out {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::EnableExtrepo);
                assert_eq!(commands.len(), 1);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![extrepo::EXTREPO_BIN, "enable", "mozilla"]
                );
            }
            other => panic!("expected PreviewReady for EnableExtrepo, got {other:?}"),
        }

        // 4. ApplyTweak (not yet applied -> allowed)
        let mut sink = RecordingSink::new();
        let tweak_spec = tweaks::spec(TweakId::TcpBbr);
        let tweak_out = dispatch_request(
            &argv_of(&["apply-tweak", "--tweak", tweak_spec.key]),
            &ctx,
            &mut sink,
        );
        match tweak_out {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::ApplyTweak);
                assert_eq!(commands.len(), 1);
                assert_eq!(commands[0].cmd.program, INSTALL_BIN);
                assert!(
                    commands[0]
                        .cmd
                        .args
                        .contains(&tweak_spec.target_path.to_owned())
                );
            }
            other => panic!("expected PreviewReady for ApplyTweak, got {other:?}"),
        }
    }

    #[test]
    fn format_jsonl_stream_round_trips_through_jsonl_decode() {
        assert_eq!(RUN_JSONL_PATH, "/run/debian-update/run.jsonl");
        assert_eq!(format_jsonl_stream(&[]), "");

        let events = vec![
            Event::RunStarted,
            Event::Note {
                step: None,
                note: Note::DrillOpen,
            },
            Event::StepSkipped {
                id: StepId(1),
                step: Step::RestartServices { count: 2 },
                reason: SkipReason::GateClosed,
            },
            Event::Warning {
                step: None,
                warning: Warning::PlanChanged,
            },
            Event::RunFinished(Summary {
                end: End::NotComplete {
                    log: PathBuf::from(RUN_JSONL_PATH),
                },
                done: 0,
                failed: 1,
                skipped: 1,
            }),
        ];

        let stream = format_jsonl_stream(&events);
        let lines: Vec<&str> = stream.lines().collect();
        assert_eq!(lines.len(), events.len());

        let decoded: Vec<Event> = lines
            .into_iter()
            .map(|line| {
                let value: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
                jsonl::decode(&value).expect("valid progress event")
            })
            .collect();

        assert_eq!(decoded, events);
    }

    #[test]
    fn bundle_and_mok_enroll_verbs_respect_gates_and_preview_cleanly() {
        let tmp = TempDir::new("dispatch-bundle-mok").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // Default closed gate -> GateClosed for both new verbs.
        let closed_ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: false,
        };
        let bundle_argv = argv_of(&[
            "apply-cachyos-bundle",
            "--manifest",
            "/var/cache/debian-update/bundle.json",
            "--sha256",
            sha,
        ]);
        let mut sink = RecordingSink::new();
        let out = dispatch_preview(&bundle_argv, &closed_ctx, &mut sink);
        assert!(matches!(
            out,
            DispatchOutcome::PreviewReady {
                verb: HelperVerb::ApplyCachyosBundle,
                ..
            }
        ));

        let mok_argv = argv_of(&["mok-enroll", "--cert", "/var/lib/dkms/mok.pub"]);
        let mut sink = RecordingSink::new();
        let out = dispatch_preview(&mok_argv, &closed_ctx, &mut sink);
        assert!(matches!(
            out,
            DispatchOutcome::PreviewReady {
                verb: HelperVerb::MokEnroll,
                ..
            }
        ));

        // Drill preview -> PreviewReady with expected sanitized commands.
        let open_ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };
        let mut sink = RecordingSink::new();
        match dispatch_preview(&bundle_argv, &open_ctx, &mut sink) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::ApplyCachyosBundle);
                assert_eq!(commands.len(), 1);
                assert_eq!(commands[0].cmd.program, apt::APT_GET);
                assert_eq!(commands[0].cmd.env_value("NEEDRESTART_SUSPEND"), Some("1"));
            }
            other => panic!("expected PreviewReady for ApplyCachyosBundle, got {other:?}"),
        }

        let mut sink = RecordingSink::new();
        match dispatch_preview(&mok_argv, &open_ctx, &mut sink) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::MokEnroll);
                assert_eq!(commands.len(), 1);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![secureboot::MOKUTIL, "--import", "/var/lib/dkms/mok.pub"]
                );
            }
            other => panic!("expected PreviewReady for MokEnroll, got {other:?}"),
        }

        // NVIDIA .run leftover refuses ApplyCachyosBundle.
        let uninstaller = root.path(nvidia::NVIDIA_RUN_UNINSTALLER);
        fs::create_dir_all(uninstaller.parent().expect("parent")).expect("mkdir");
        fs::write(&uninstaller, "#!/bin/sh\n").expect("write");
        let mut sink = RecordingSink::new();
        let out = dispatch_preview(&bundle_argv, &open_ctx, &mut sink);
        assert!(matches!(out, DispatchOutcome::SafetyRefused { .. }));
    }

    #[test]
    fn dispatch_preview_covers_all_29_verbs_in_closed_gate_mode() {
        let tmp = TempDir::new("dispatch-all-29").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fp = clean_upgrade_fingerprint();
        let fake = FakeRunner::new()
            .on(
                &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                fixture_ok(clean_upgrade_sim_text()),
            )
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                fixture_ok("curl\t8.10.0-1\tamd64\tii \tcurl\n"),
            );
        let tweak_spec = tweaks::spec(TweakId::TcpBbr);
        let applied_tweak_path = root.path(tweak_spec.target_path);
        fs::create_dir_all(applied_tweak_path.parent().expect("parent")).expect("mkdir");
        fs::write(&applied_tweak_path, format!("{}\n", tweaks::MARKER_LINE))
            .expect("write managed tweak");
        let setup_mode_path = root.path(SETUP_MODE_EFIVAR);
        fs::create_dir_all(setup_mode_path.parent().expect("efivars parent")).expect("mkdir");
        fs::write(&setup_mode_path, [0x06, 0x00, 0x00, 0x00, 0x01]).expect("write SetupMode=1");

        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: false,
        };

        let cases: Vec<(HelperVerb, Vec<String>)> = vec![
            (
                HelperVerb::ApplyPlan,
                argv_of(&["apply-plan", "--fingerprint", fp.as_str()]),
            ),
            (HelperVerb::Repair, argv_of(&["repair"])),
            (HelperVerb::Install, argv_of(&["install", "--", "curl"])),
            (HelperVerb::Remove, argv_of(&["remove", "--", "curl"])),
            (
                HelperVerb::RestartServices,
                argv_of(&["restart-services", "--", "ssh.service"]),
            ),
            (
                HelperVerb::ApplyConffile,
                argv_of(&[
                    "apply-conffile",
                    "--choice",
                    "keep-mine",
                    "--",
                    "/etc/default/grub",
                ]),
            ),
            (
                HelperVerb::ApplyTweak,
                argv_of(&["apply-tweak", "--tweak", tweak_spec.key]),
            ),
            (
                HelperVerb::RevertTweak,
                argv_of(&["revert-tweak", "--tweak", tweak_spec.key]),
            ),
            (
                HelperVerb::EnableExtrepo,
                argv_of(&["enable-extrepo", "--repo", "mozilla"]),
            ),
            (
                HelperVerb::KernelInstall,
                argv_of(&["kernel-install", "--", "6.18.2-2-cachyos"]),
            ),
            (
                HelperVerb::KernelRemove,
                argv_of(&["kernel-remove", "--", "6.12.48+deb13-amd64"]),
            ),
            (
                HelperVerb::SignMok,
                argv_of(&[
                    "sign-mok",
                    "--",
                    "/usr/lib/modules/6.12.48+deb13-amd64/updates/dkms/nvidia.ko.zst",
                ]),
            ),
            (
                HelperVerb::NvidiaApply,
                argv_of(&["nvidia-apply", "--version", "550.144.03-1"]),
            ),
            (
                HelperVerb::ApplyCachyosBundle,
                argv_of(&[
                    "apply-cachyos-bundle",
                    "--manifest",
                    "/var/cache/debian-update/bundle.json",
                    "--sha256",
                    fp.as_str(),
                ]),
            ),
            (
                HelperVerb::MokEnroll,
                argv_of(&["mok-enroll", "--cert", "/var/lib/dkms/mok.pub"]),
            ),
            (
                HelperVerb::ApplyFirewall,
                argv_of(&["apply-firewall", "--profile", "home"]),
            ),
            (
                HelperVerb::ManageGroup,
                argv_of(&[
                    "manage-group",
                    "--user",
                    "alice",
                    "--group",
                    "video",
                    "--action",
                    "add",
                ]),
            ),
            (
                HelperVerb::ModernizeSources,
                argv_of(&["modernize-sources", "--assume-no"]),
            ),
            (
                HelperVerb::InstallLocalDeb,
                argv_of(&[
                    "install-local-deb",
                    "--deb",
                    "/var/cache/debian-update/sample.deb",
                    "--sha256",
                    fp.as_str(),
                ]),
            ),
            (
                HelperVerb::SetupMultilib,
                argv_of(&["setup-multilib", "--enable-i386", "--", "libc6:i386"]),
            ),
            (
                HelperVerb::LimineDeploy,
                argv_of(&["limine-deploy", "--signer-mode", "shim-mok", "--test-once"]),
            ),
            (
                HelperVerb::LimineCommit,
                argv_of(&["limine-commit", "--kernel", "6.18.2-2-cachyos"]),
            ),
            (
                HelperVerb::LimineRollbackGrub,
                argv_of(&["limine-rollback-grub"]),
            ),
            (
                HelperVerb::LimineSnapperSync,
                argv_of(&["limine-snapper-sync", "--depth", "5"]),
            ),
            (
                HelperVerb::LimineSbctlSetup,
                argv_of(&["limine-sbctl-setup", "--microsoft"]),
            ),
            (HelperVerb::LimineCheckHash, argv_of(&["limine-check-hash"])),
            (
                HelperVerb::LimineApplyConfig,
                argv_of(&[
                    "limine-apply-config",
                    "--config-path",
                    "/var/cache/debian-update/limine-zone1.conf",
                    "--config-sha256",
                    fp.as_str(),
                ]),
            ),
            (
                HelperVerb::GrubUpdateCmdline,
                argv_of(&["grub-update-cmdline", "--cmdline", "quiet splash"]),
            ),
            (
                HelperVerb::EacSetupGrub,
                argv_of(&[
                    "eac-setup-grub",
                    "--manifest",
                    "/var/cache/debian-update/eac-bundle.json",
                    "--sha256",
                    fp.as_str(),
                ]),
            ),
            (HelperVerb::EacBootNext, argv_of(&["eac-boot-next"])),
            (HelperVerb::EacRollback, argv_of(&["eac-rollback"])),
            (
                HelperVerb::DiskMountAdd,
                argv_of(&[
                    "disk-mount-add",
                    "--uuid",
                    "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
                    "--fs-type",
                    "ext4",
                    "--mount-point",
                    "/mnt/games",
                    "--preset",
                    "gaming",
                    "--timeout",
                    "10",
                ]),
            ),
            (
                HelperVerb::DiskMountRemove,
                argv_of(&[
                    "disk-mount-remove",
                    "--uuid",
                    "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
                    "--mount-point",
                    "/mnt/games",
                ]),
            ),
            (
                HelperVerb::DiskMountUnmount,
                argv_of(&["disk-mount-unmount", "--mount-point", "/mnt/games"]),
            ),
            (
                HelperVerb::ConfigureReadonlyProbes,
                argv_of(&["configure-readonly-probes", "--categories", "bootloader-esp"]),
            ),
            (
                HelperVerb::SdbootDeploy,
                argv_of(&["sdboot-deploy", "--profile", "eac-unified", "--test-once"]),
            ),
            (
                HelperVerb::SdbootApplyConfig,
                argv_of(&[
                    "sdboot-apply-config",
                    "--config-path",
                    "/etc/default/norse-sdboot",
                    "--config-sha256",
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                ]),
            ),
            (
                HelperVerb::SdbootSyncSnapper,
                argv_of(&["sdboot-sync-snapper", "--depth", "5"]),
            ),
            (HelperVerb::SdbootCheck, argv_of(&["sdboot-check"])),
            (
                HelperVerb::SdbootRollbackGrub,
                argv_of(&["sdboot-rollback-grub"]),
            ),
            (
                HelperVerb::RefindDeploy,
                argv_of(&["refind-deploy", "--test-once"]),
            ),
            (
                HelperVerb::RefindApplyConfig,
                argv_of(&[
                    "refind-apply-config",
                    "--config-path",
                    "/etc/default/norse-refind",
                    "--config-sha256",
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                ]),
            ),
            (HelperVerb::RefindCheck, argv_of(&["refind-check"])),
            (
                HelperVerb::RefindRollbackGrub,
                argv_of(&["refind-rollback-grub"]),
            ),
            (HelperVerb::PrinterSetup, argv_of(&["printer-setup"])),
            (
                HelperVerb::PrinterAdd,
                argv_of(&[
                    "printer-add",
                    "--name",
                    "Office_Laser",
                    "--uri",
                    "ipps://192.168.1.50:443/ipp/print",
                ]),
            ),
            (
                HelperVerb::PrinterManage,
                argv_of(&[
                    "printer-manage",
                    "--name",
                    "Office_Laser",
                    "--action",
                    "set-default",
                ]),
            ),
            (
                HelperVerb::InstallHeldSafe,
                argv_of(&[
                    "install-held-safe",
                    "--order-digest",
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "--",
                    "mesa-vulkan-drivers",
                ]),
            ),
        ];

        assert_eq!(cases.len(), HelperVerb::ALL.len());
        for (expected_verb, argv) in cases {
            let mut sink = RecordingSink::new();
            let outcome = dispatch_preview(&argv, &ctx, &mut sink);
            assert!(
                !matches!(outcome, DispatchOutcome::GateClosed { .. }),
                "expected open gate in Public Beta for {expected_verb}, got {outcome:?}"
            );
        }
    }

    #[test]
    fn new_sysadmin_and_local_deb_verbs_preview_and_enforce_safety() {
        let tmp = TempDir::new("dispatch-new-4").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        // ApplyFirewall (home) without SSH detected: must NOT blindly open 22/tcp, still allows mDNS
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["apply-firewall", "--profile", "home"]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::ApplyFirewall);
                assert!(
                    !commands
                        .iter()
                        .any(|c| c.cmd.args.contains(&"22/tcp".to_owned()))
                );
                assert!(
                    commands
                        .iter()
                        .any(|c| c.cmd.args.contains(&"5353/udp".to_owned()))
                );
            }
            other => panic!("expected PreviewReady for ApplyFirewall home, got {other:?}"),
        }

        // ApplyFirewall (home) with SSH configured on a custom port: preserves that exact port
        let sshd_path = root.path("/etc/ssh/sshd_config");
        fs::create_dir_all(sshd_path.parent().expect("parent")).expect("mkdir ssh");
        fs::write(&sshd_path, "Port 2222\n").expect("write sshd_config");
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["apply-firewall", "--profile", "home"]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::ApplyFirewall);
                assert!(
                    commands
                        .iter()
                        .any(|c| c.cmd.args.contains(&"2222/tcp".to_owned()))
                );
                assert!(
                    !commands
                        .iter()
                        .any(|c| c.cmd.args.contains(&"22/tcp".to_owned()))
                );
                assert!(
                    commands
                        .iter()
                        .any(|c| c.cmd.args.contains(&"5353/udp".to_owned()))
                );
            }
            other => panic!("expected PreviewReady for ApplyFirewall home+ssh, got {other:?}"),
        }

        // ApplyFirewall refuses unmanaged nftables rules
        let nft_path = root.path(sysadmin::NFTABLES_CONF);
        fs::create_dir_all(nft_path.parent().expect("parent")).expect("mkdir");
        fs::write(
            &nft_path,
            "flush ruleset\ntable inet filter {\n  chain input {\n    tcp dport 9999 accept\n  }\n}\n",
        )
        .expect("write nft");
        let mut sink = RecordingSink::new();
        let blocked = dispatch_preview(
            &argv_of(&["apply-firewall", "--profile", "public"]),
            &ctx,
            &mut sink,
        );
        assert!(matches!(blocked, DispatchOutcome::SafetyRefused { .. }));

        // ManageGroup add & remove
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "manage-group",
                "--user",
                "alice",
                "--group",
                "render",
                "--action",
                "add",
            ]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::ManageGroup);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![USERMOD_BIN, "-aG", "render", "--", "alice"]
                );
            }
            other => panic!("expected PreviewReady for ManageGroup add, got {other:?}"),
        }

        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "manage-group",
                "--user",
                "alice",
                "--group",
                "dialout",
                "--action",
                "remove",
            ]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::ManageGroup);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![GPASSWD_BIN, "-d", "alice", "dialout"]
                );
            }
            other => panic!("expected PreviewReady for ManageGroup dialout remove, got {other:?}"),
        }

        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "manage-group",
                "--user",
                "alice",
                "--group",
                "sudo",
                "--action",
                "add",
            ]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::ManageGroup);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![USERMOD_BIN, "-aG", "sudo", "--", "alice"]
                );
            }
            other => panic!("expected PreviewReady for ManageGroup sudo add, got {other:?}"),
        }

        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "manage-group",
                "--user",
                "alice",
                "--group",
                "sudo",
                "--action",
                "remove",
            ]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::InvalidRequest { reason } => {
                assert!(
                    reason.contains("sudo") && reason.contains("lockout"),
                    "unexpected rejection reason: {reason}"
                );
            }
            other => panic!("expected InvalidRequest for ManageGroup sudo remove, got {other:?}"),
        }

        // ModernizeSources --assume-no
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["modernize-sources", "--assume-no"]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::ModernizeSources);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![bootverify::APT, "modernize-sources", "--assume-no"]
                );
            }
            other => panic!("expected PreviewReady for ModernizeSources, got {other:?}"),
        }

        // InstallLocalDeb
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "install-local-deb",
                "--deb",
                "/var/cache/debian-update/test.deb",
                "--sha256",
                sha,
            ]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::InstallLocalDeb);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![
                        apt::APT_GET,
                        "install",
                        "--",
                        "/var/cache/debian-update/test.deb"
                    ]
                );
                assert_eq!(commands[0].cmd.env_value("NEEDRESTART_SUSPEND"), Some("1"));
            }
            other => panic!("expected PreviewReady for InstallLocalDeb, got {other:?}"),
        }

        // SetupMultilib with --enable-i386 and allowlisted packages
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "setup-multilib",
                "--enable-i386",
                "--",
                "libc6:i386",
                "libvulkan1:i386",
            ]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::SetupMultilib);
                assert_eq!(commands.len(), 3);
                assert_eq!(
                    commands[0].cmd.argv(),
                    vec![dpkg::DPKG, "--add-architecture", "i386"]
                );
                assert_eq!(commands[1].cmd.argv(), vec![apt::APT_GET, "update"]);
                assert_eq!(
                    commands[2].cmd.argv(),
                    vec![
                        apt::APT_GET,
                        "install",
                        "-y",
                        "--",
                        "libc6:i386",
                        "libvulkan1:i386"
                    ]
                );
            }
            other => panic!("expected PreviewReady for SetupMultilib, got {other:?}"),
        }
    }

    #[test]
    fn limine_and_sbctl_verbs_preview_and_enforce_safety() {
        let tmp = TempDir::new("dispatch-limine").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        // 1. LimineDeploy with test_once=true previews:
        //    - limine enroll-config with 128-hex BLAKE2b digest (never a file path)
        //    - non-in-place signing + sbverify
        //    - efibootmgr --create-only --disk ... --part ... (never --create, never --bootorder)
        //    - efibootmgr --bootnext with dynamic BootNum (never hardcoded "0000")
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["limine-deploy", "--signer-mode", "shim-mok", "--test-once"]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::LimineDeploy);
                let enroll = commands
                    .iter()
                    .find(|c| {
                        c.cmd.program == limine::CLEAN_LIMINE_BIN
                            && c.cmd.args.first().map(String::as_str) == Some("enroll-config")
                    })
                    .expect("LimineDeploy must preview limine enroll-config");
                assert_eq!(enroll.cmd.args.len(), 3);
                assert!(
                    limine::is_valid_blake2b_hex(&enroll.cmd.args[2]),
                    "enroll-config arg 2 must be a 128-hex BLAKE2b digest, got {:?}",
                    enroll.cmd.args[2]
                );

                let sign = commands
                    .iter()
                    .find(|c| c.cmd.program == SBSIGN_BIN)
                    .expect("shim-mok must preview sbsign");
                let out_idx = sign
                    .cmd
                    .args
                    .iter()
                    .position(|a| a == "--output")
                    .expect("sbsign --output");
                let out_path = &sign.cmd.args[out_idx + 1];
                let in_path = sign.cmd.args.last().expect("sbsign input");
                assert_ne!(
                    out_path, in_path,
                    "sbsign must NEVER sign in-place (output == input)"
                );
                assert!(
                    commands.iter().any(|c| c.cmd.program == SBVERIFY_BIN),
                    "LimineDeploy must preview sbverify after signing"
                );

                assert!(
                    commands.iter().any(|c| c.cmd.program == EFIBOOTMGR_BIN
                        && c.cmd.args.iter().any(|a| a == "--create-only")
                        && c.cmd.args.iter().any(|a| a == "--disk")
                        && c.cmd.args.iter().any(|a| a == "--part")),
                    "LimineDeploy must use efibootmgr --create-only --disk ... --part ..."
                );
                assert!(
                    !commands.iter().any(|c| c.cmd.program == EFIBOOTMGR_BIN
                        && (c.cmd.args.iter().any(|a| a == "--create")
                            || c.cmd.args.iter().any(|a| a == "--bootorder"))),
                    "LimineDeploy --test-once must NEVER use --create or alter --bootorder"
                );
                let bootnext = commands
                    .iter()
                    .find(|c| {
                        c.cmd.program == EFIBOOTMGR_BIN
                            && c.cmd.args.iter().any(|a| a == "--bootnext")
                    })
                    .expect("LimineDeploy --test-once must preview efibootmgr --bootnext");
                assert!(
                    !bootnext.cmd.args.iter().any(|a| a == "0000"),
                    "BootNext must never hardcode 0000"
                );
                for c in &commands {
                    let joined = c.cmd.argv().join(" ").to_ascii_lowercase();
                    assert!(!joined.contains("sign-all"));
                    assert!(!joined.contains("efi/debian"));
                    assert!(!joined.contains("efi/boot"));
                    assert!(!joined.contains("efi/microsoft"));
                    assert!(!joined.contains("efi/refind"));
                    assert!(!joined.contains("/boot/grub"));
                }
            }
            other => panic!("expected PreviewReady for LimineDeploy, got {other:?}"),
        }

        // 2. LimineDeploy with signer_mode=sbctl uses non-in-place `sbctl sign -o`, NEVER `sbctl sign-all`.
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["limine-deploy", "--signer-mode", "sbctl"]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::LimineDeploy);
                let sbctl_sign = commands
                    .iter()
                    .find(|c| {
                        c.cmd.program == limine::SBCTL_BIN
                            && c.cmd.args.first().map(String::as_str) == Some("sign")
                    })
                    .expect("sbctl sign step");
                assert_eq!(sbctl_sign.cmd.args.get(1).map(String::as_str), Some("-o"));
                assert_ne!(
                    sbctl_sign.cmd.args.get(2),
                    sbctl_sign.cmd.args.get(3),
                    "sbctl sign must NEVER sign in-place"
                );
                assert!(
                    !commands
                        .iter()
                        .any(|c| c.cmd.args.iter().any(|a| a == "sign-all"))
                );
            }
            other => panic!("expected PreviewReady for LimineDeploy sbctl, got {other:?}"),
        }

        // 3. LimineRollbackGrub with --purge-limine-dir removes ONLY /boot/efi/EFI/limine.
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["limine-rollback-grub", "--purge-limine-dir"]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::LimineRollbackGrub);
                assert_eq!(commands.len(), 2);
                assert_eq!(commands[0].cmd.program, EFIBOOTMGR_BIN);
                assert!(
                    !commands[0].cmd.args.iter().any(|a| a == "0000"),
                    "LimineRollbackGrub must not hardcode 0000"
                );
                assert_eq!(
                    commands[1].cmd.argv(),
                    vec![RM_BIN, "-rf", "--", "/boot/efi/EFI/limine"]
                );
            }
            other => panic!("expected PreviewReady for LimineRollbackGrub, got {other:?}"),
        }

        // 4. LimineSbctlSetup refused without UEFI / SetupMode == 1, succeeds with SetupMode == 1.
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&["limine-sbctl-setup", "--microsoft"]),
                &ctx,
                &mut sink
            ),
            DispatchOutcome::SafetyRefused { .. }
        ));

        let setup_mode_path = root.path(SETUP_MODE_EFIVAR);
        fs::create_dir_all(setup_mode_path.parent().expect("parent")).expect("mkdir");
        fs::write(&setup_mode_path, [0x06, 0x00, 0x00, 0x00, 0x00]).expect("SetupMode=0");
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&["limine-sbctl-setup", "--microsoft"]),
                &ctx,
                &mut sink
            ),
            DispatchOutcome::SafetyRefused { .. }
        ));

        fs::write(&setup_mode_path, [0x06, 0x00, 0x00, 0x00, 0x01]).expect("SetupMode=1");
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["limine-sbctl-setup", "--microsoft"]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::LimineSbctlSetup);
                assert!(commands.iter().any(|c| {
                    c.cmd.argv()
                        == vec![
                            limine::SBCTL_BIN,
                            "enroll-keys",
                            "--microsoft",
                            "--custom",
                            "--firmware-builtin",
                        ]
                }));
                assert!(
                    !commands
                        .iter()
                        .any(|c| c.cmd.args.iter().any(|a| a == "sign-all"))
                );
            }
            other => panic!("expected PreviewReady for LimineSbctlSetup, got {other:?}"),
        }

        // ASUS board omits --firmware-builtin while preserving --microsoft --custom.
        let dmi_vendor = root.path("/sys/devices/virtual/dmi/id/board_vendor");
        fs::create_dir_all(dmi_vendor.parent().expect("parent")).expect("mkdir");
        fs::write(&dmi_vendor, "ASUSTeK COMPUTER INC.\n").expect("write vendor");
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["limine-sbctl-setup", "--microsoft"]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::LimineSbctlSetup);
                assert!(commands.iter().any(|c| {
                    c.cmd.argv()
                        == vec![limine::SBCTL_BIN, "enroll-keys", "--microsoft", "--custom"]
                }));
            }
            other => panic!("expected PreviewReady for ASUS LimineSbctlSetup, got {other:?}"),
        }

        // 5. Foreign ESP path override in /etc/default/norse-limine is refused before any command.
        let defaults = root.path("/etc/default/norse-limine");
        fs::create_dir_all(defaults.parent().expect("parent")).expect("mkdir");
        fs::write(&defaults, "ESP_PATH=/boot/efi/EFI/debian\n").expect("write foreign esp");
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(&argv_of(&["limine-commit"]), &ctx, &mut sink),
            DispatchOutcome::SafetyRefused { .. }
        ));
    }

    #[test]
    fn grub_update_cmdline_preview_and_refuses_symlinks_and_bad_tokens() {
        let tmp = TempDir::new("dispatch-grub-cmdline").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();

        // 1. Default open gate returns PreviewReady in Public Beta.
        let closed_ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: false,
        };
        let mut sink = RecordingSink::new();
        let closed_out = dispatch_preview(
            &argv_of(&["grub-update-cmdline", "--cmdline", "quiet splash"]),
            &closed_ctx,
            &mut sink,
        );
        assert!(matches!(
            closed_out,
            DispatchOutcome::PreviewReady {
                verb: HelperVerb::GrubUpdateCmdline,
                ..
            }
        ));

        // 2. Drill preview returns PreviewReady with UPDATE_GRUB_BIN.
        let open_ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "grub-update-cmdline",
                "--cmdline",
                "quiet nvidia-drm.modeset=1",
            ]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::GrubUpdateCmdline);
                assert_eq!(commands.len(), 1);
                assert_eq!(commands[0].cmd.argv(), vec![UPDATE_GRUB_BIN]);
                assert!(commands[0].description.contains(grub::CMDLINE_DROP_IN_PATH));
                assert!(commands[0].description.contains("audit_boot"));
            }
            other => panic!("expected PreviewReady for GrubUpdateCmdline, got {other:?}"),
        }

        // 3. Invalid tokens (shell injection or root=) return InvalidRequest.
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&["grub-update-cmdline", "--cmdline", "root=UUID=1234"]),
                &open_ctx,
                &mut sink,
            ),
            DispatchOutcome::InvalidRequest { .. }
        ));

        // 4. Symlink at 95-norse-cmdline.cfg is refused with SafetyRefused.
        let drop_in_dir = root.path(grub::DROP_IN_DIR);
        fs::create_dir_all(&drop_in_dir).expect("mkdir grub.d");
        let outside = tmp.path().join("outside.cfg");
        fs::write(&outside, "GRUB_TIMEOUT=1\n").expect("write outside");
        std::os::unix::fs::symlink(&outside, root.path(grub::CMDLINE_DROP_IN_PATH))
            .expect("symlink drop-in");
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&["grub-update-cmdline", "--cmdline", "quiet"]),
                &open_ctx,
                &mut sink,
            ),
            DispatchOutcome::SafetyRefused { .. }
        ));

        // 5. Symlink at /etc/default/grub.d is refused with SafetyRefused.
        fs::remove_file(root.path(grub::CMDLINE_DROP_IN_PATH)).expect("rm symlink");
        fs::remove_dir(&drop_in_dir).expect("rmdir grub.d");
        let outside_dir = tmp.path().join("outside-dir");
        fs::create_dir_all(&outside_dir).expect("mkdir outside-dir");
        std::os::unix::fs::symlink(&outside_dir, &drop_in_dir).expect("symlink grub.d");
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&["grub-update-cmdline", "--cmdline", "quiet"]),
                &open_ctx,
                &mut sink,
            ),
            DispatchOutcome::SafetyRefused { .. }
        ));
    }

    #[test]
    fn eac_verbs_preview_and_enforce_uefi_and_nvidia_safety() {
        let tmp = TempDir::new("dispatch-eac").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();
        let fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let open_ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        // Without /sys/firmware/efi, eac-setup-grub and eac-boot-next are SafetyRefused.
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&[
                    "eac-setup-grub",
                    "--manifest",
                    "/var/cache/debian-update/eac.json",
                    "--sha256",
                    fp,
                ]),
                &open_ctx,
                &mut sink,
            ),
            DispatchOutcome::SafetyRefused { .. }
        ));
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(&argv_of(&["eac-boot-next", "--reboot"]), &open_ctx, &mut sink),
            DispatchOutcome::SafetyRefused { .. }
        ));

        // With /sys/firmware/efi, previews succeed.
        fs::create_dir_all(root.path("/sys/firmware/efi")).expect("mkdir efi");
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "eac-setup-grub",
                "--manifest",
                "/var/cache/debian-update/eac.json",
                "--sha256",
                fp,
                "--ack-recovery-keys",
            ]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::EacSetupGrub);
                assert_eq!(commands.len(), 2);
                assert!(commands[1].cmd.args.iter().any(|a| a == "--create-only"));
            }
            other => panic!("expected PreviewReady for EacSetupGrub, got {other:?}"),
        }

        // Systemd host: preview_eac_boot_next emits systemctl reboot.
        fs::create_dir_all(root.path("/run/systemd/system")).expect("mkdir systemd");
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["eac-boot-next", "--reboot"]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::EacBootNext);
                assert_eq!(commands.len(), 2);
                assert_eq!(commands[1].cmd.argv(), vec![SYSTEMCTL_BIN, "reboot"]);
            }
            other => panic!("expected PreviewReady for EacBootNext, got {other:?}"),
        }

        // Non-systemd host: prefers loginctl reboot when present, else /sbin/shutdown -r now.
        fs::remove_dir_all(root.path("/run/systemd/system")).expect("rm systemd");
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["eac-boot-next", "--reboot"]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::EacBootNext);
                assert_eq!(commands.len(), 2);
                assert_eq!(commands[1].cmd.argv(), vec![SHUTDOWN_BIN, "-r", "now"]);
            }
            other => panic!("expected PreviewReady for non-systemd EacBootNext, got {other:?}"),
        }
        fs::create_dir_all(root.path("/usr/bin")).expect("mkdir usr/bin");
        fs::write(root.path(USR_LOGINCTL_BIN), b"elf").expect("write loginctl");
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["eac-boot-next", "--reboot"]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::EacBootNext);
                assert_eq!(commands.len(), 2);
                assert_eq!(commands[1].cmd.argv(), vec![USR_LOGINCTL_BIN, "reboot"]);
            }
            other => panic!("expected PreviewReady for elogind EacBootNext, got {other:?}"),
        }

        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["eac-rollback", "--restore-grub-shim"]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::EacRollback);
                assert_eq!(commands.len(), 3);
            }
            other => panic!("expected PreviewReady for EacRollback, got {other:?}"),
        }

        // EacRollback previews apt-get purge + update-grub when EAC packages are installed.
        fs::create_dir_all(root.path("/usr/sbin")).expect("mkdir usr/sbin");
        fs::write(root.path(UPDATE_GRUB_BIN), b"#!/bin/sh\n").expect("write update-grub");
        let eac_pkgs_fake = FakeRunner::new().on(
            &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
            fixture_ok(
                "linux-image-6.18.0-2-cachyos-eac\t6.18.0-2\tamd64\tii \tkernel\n\
                 norse-cachyos-eac-runtime\t1.0-1\tamd64\tii \tutils\n",
            ),
        );
        let eac_pkgs_ctx = HelperContext {
            root: &root,
            runner: &eac_pkgs_fake,
            user_home: None,
            allow_drill_override: true,
        };
        let mut sink = RecordingSink::new();
        match dispatch_preview(&argv_of(&["eac-rollback"]), &eac_pkgs_ctx, &mut sink) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::EacRollback);
                assert_eq!(commands.len(), 4);
                assert_eq!(commands[2].cmd.program, apt::APT_GET);
                assert!(commands[2].cmd.args.contains(&"purge".to_owned()));
                assert!(commands[2].cmd.args.contains(&"linux-image-6.18.0-2-cachyos-eac".to_owned()));
                assert!(commands[2].cmd.args.contains(&"norse-cachyos-eac-runtime".to_owned()));
                assert_eq!(commands[3].cmd.program, UPDATE_GRUB_BIN);
            }
            other => panic!("expected PreviewReady for EacRollback with packages, got {other:?}"),
        }

        // EacRollback refuses while booted into a CachyOS EAC kernel.
        fs::create_dir_all(root.path("/proc/sys/kernel")).expect("mkdir proc");
        fs::write(
            root.path("/proc/sys/kernel/osrelease"),
            "6.18.0-2-cachyos-eac\n",
        )
        .expect("write eac osrelease");
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(&argv_of(&["eac-rollback"]), &eac_pkgs_ctx, &mut sink),
            DispatchOutcome::SafetyRefused { .. }
        ));
    }

    #[test]
    fn ubuntu_and_system76_distro_guards_enforce_install_local_deb_revert_tweak_and_eac() {
        let tmp = TempDir::new("dispatch-ubuntu-guards").expect("tmp");
        let root = SysRoot::at(tmp.path());
        fs::create_dir_all(root.path("/etc/apt")).expect("mkdir etc/apt");
        fs::write(
            root.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        )
        .expect("os-release");
        fs::write(
            root.path("/etc/apt/sources.list"),
            "deb http://archive.ubuntu.com/ubuntu noble main universe\n",
        )
        .expect("sources.list");
        fs::create_dir_all(root.path("/run/systemd/system")).expect("mkdir systemd");
        fs::create_dir_all(root.path("/sys/firmware/efi")).expect("mkdir efi");

        let fake = FakeRunner::new();
        let ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        // 1. Debian-only driver/firmware/branding packages blocked on Ubuntu-family.
        for deb_pkg in [
            "nvidia-driver",
            "nvidia-open",
            "firmware-amd-graphics",
            "firmware-iwlwifi",
            "firmware-realtek",
            "firmware-misc-nonfree",
            "desktop-base",
        ] {
            let mut sink = RecordingSink::new();
            let outcome = dispatch_preview(
                &argv_of(&["install", "--", deb_pkg]),
                &ctx,
                &mut sink,
            );
            assert!(
                matches!(outcome, DispatchOutcome::SafetyRefused { .. }),
                "{deb_pkg} must be refused on Ubuntu, got {outcome:?}"
            );
        }

        // 2. Arch/CachyOS repacks blocked outside Debian Sid.
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut sink = RecordingSink::new();
        let repack_outcome = dispatch_preview(
            &argv_of(&[
                "install-local-deb",
                "--deb",
                "/var/cache/debian-update/lutris_0.5.18+cachyos1_amd64.deb",
                "--sha256",
                sha,
            ]),
            &ctx,
            &mut sink,
        );
        assert!(matches!(
            repack_outcome,
            DispatchOutcome::SafetyRefused { .. }
        ));

        // 3. Ubuntu EAC preview uses "Ubuntu CachyOS EAC" and refuses --allow-grub-shimless.
        let mut sink = RecordingSink::new();
        let shimless_outcome = dispatch_preview(
            &argv_of(&[
                "eac-setup-grub",
                "--manifest",
                "/var/cache/debian-update/eac.json",
                "--sha256",
                sha,
                "--allow-grub-shimless",
            ]),
            &ctx,
            &mut sink,
        );
        assert!(matches!(
            shimless_outcome,
            DispatchOutcome::SafetyRefused { .. }
        ));

        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "eac-setup-grub",
                "--manifest",
                "/var/cache/debian-update/eac.json",
                "--sha256",
                sha,
            ]),
            &ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { commands, .. } => {
                assert!(
                    commands[1]
                        .cmd
                        .args
                        .iter()
                        .any(|a| a == "Ubuntu CachyOS EAC")
                );
            }
            other => panic!("expected PreviewReady for Ubuntu EAC, got {other:?}"),
        }

        // 4. system76-scheduler blocks ananicy-cpp/scx in Install and scx-scheds-norse /
        //    cachyos-ananicy-rules-norse in InstallLocalDeb.
        fs::create_dir_all(root.path("/var/lib/dpkg")).expect("mkdir dpkg");
        fs::write(
            root.path("/var/lib/dpkg/status"),
            "Package: system76-scheduler\nStatus: install ok installed\nVersion: 2.0.0\n\n",
        )
        .expect("dpkg status");
        for pkg in ["ananicy-cpp", "scx"] {
            let mut sink = RecordingSink::new();
            assert!(matches!(
                dispatch_preview(&argv_of(&["install", "--", pkg]), &ctx, &mut sink),
                DispatchOutcome::SafetyRefused { .. }
            ));
        }
        for deb in [
            "/var/cache/debian-update/scx-scheds-norse_1.0.9-1_amd64.deb",
            "/var/cache/debian-update/cachyos-ananicy-rules-norse_1.0-1_all.deb",
        ] {
            let mut sink = RecordingSink::new();
            assert!(matches!(
                dispatch_preview(
                    &argv_of(&["install-local-deb", "--deb", deb, "--sha256", sha]),
                    &ctx,
                    &mut sink
                ),
                DispatchOutcome::SafetyRefused { .. }
            ));
        }

        // 5. RevertTweak guarded by shield::allows_tweak (non-systemd hides TransparentHugepages).
        fs::remove_dir_all(root.path("/run/systemd/system")).expect("rm systemd");
        fs::write(
            root.path("/etc/os-release"),
            "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
        )
        .expect("debian os-release");
        fs::write(
            root.path("/etc/apt/sources.list"),
            "deb http://deb.debian.org/debian trixie main\n",
        )
        .expect("debian sources.list");
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&["revert-tweak", "--tweak", "transparent-hugepages"]),
                &ctx,
                &mut sink,
            ),
            DispatchOutcome::SafetyRefused { .. }
        ));
    }

    #[test]
    fn disk_mount_verbs_preview_and_enforce_gate_and_symlink_safety() {
        let tmp = TempDir::new("dispatch-disk-mount").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new();

        let closed_ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: false,
        };
        let open_ctx = HelperContext {
            root: &root,
            runner: &fake,
            user_home: None,
            allow_drill_override: true,
        };

        // 1. Default open gate returns PreviewReady in Public Beta.
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&[
                    "disk-mount-add",
                    "--uuid",
                    "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
                    "--fs-type",
                    "ext4",
                    "--mount-point",
                    "/mnt/games",
                    "--preset",
                    "gaming",
                    "--timeout",
                    "10",
                ]),
                &closed_ctx,
                &mut sink,
            ),
            DispatchOutcome::PreviewReady {
                verb: HelperVerb::DiskMountAdd,
                ..
            }
        ));

        // 2. Drill-open previews succeed for all 3 verbs.
        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "disk-mount-add",
                "--uuid",
                "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
                "--fs-type",
                "ext4",
                "--mount-point",
                "/mnt/games",
                "--preset",
                "gaming",
                "--timeout",
                "10",
            ]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::DiskMountAdd);
                assert_eq!(commands.len(), 3);
                assert_eq!(commands[0].cmd.program, FINDMNT_BIN);
                assert_eq!(commands[1].cmd.argv(), vec![SYSTEMCTL_BIN, "daemon-reload"]);
                assert_eq!(commands[2].cmd.argv(), vec![MOUNT_BIN, "/mnt/games"]);
            }
            other => panic!("expected PreviewReady for DiskMountAdd, got {other:?}"),
        }

        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&[
                "disk-mount-remove",
                "--uuid",
                "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
                "--mount-point",
                "/mnt/games",
            ]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::DiskMountRemove);
                assert_eq!(commands.len(), 3);
                assert_eq!(commands[0].cmd.argv(), vec![UMOUNT_BIN, "--", "/mnt/games"]);
            }
            other => panic!("expected PreviewReady for DiskMountRemove, got {other:?}"),
        }

        let mut sink = RecordingSink::new();
        match dispatch_preview(
            &argv_of(&["disk-mount-unmount", "--mount-point", "/mnt/games"]),
            &open_ctx,
            &mut sink,
        ) {
            DispatchOutcome::PreviewReady { verb, commands, .. } => {
                assert_eq!(verb, HelperVerb::DiskMountUnmount);
                assert_eq!(commands.len(), 1);
                assert_eq!(commands[0].cmd.argv(), vec![UMOUNT_BIN, "--", "/mnt/games"]);
            }
            other => panic!("expected PreviewReady for DiskMountUnmount, got {other:?}"),
        }

        // 3. Symlink /etc/fstab is refused with SafetyRefused.
        let etc = root.path("/etc");
        fs::create_dir_all(&etc).expect("mkdir etc");
        let outside = tmp.path().join("outside-fstab");
        fs::write(&outside, "").expect("write outside");
        std::os::unix::fs::symlink(&outside, root.path(FSTAB_PATH)).expect("symlink fstab");
        let mut sink = RecordingSink::new();
        assert!(matches!(
            dispatch_preview(
                &argv_of(&[
                    "disk-mount-add",
                    "--uuid",
                    "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
                    "--fs-type",
                    "ext4",
                    "--mount-point",
                    "/mnt/games",
                    "--preset",
                    "gaming",
                    "--timeout",
                    "10",
                ]),
                &open_ctx,
                &mut sink,
            ),
            DispatchOutcome::SafetyRefused { .. }
        ));
    }
}
