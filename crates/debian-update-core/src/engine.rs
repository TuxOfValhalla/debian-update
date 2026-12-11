//! Shared pre-run and post-run update orchestration engine (`core::engine`).
//!
//! Strictly pure and read-only: every system inspection goes through [`SysRoot`] and
//! [`CommandRunner`]. Nothing here executes mutating commands, writes to `/etc` or
//! `/var/lib/dpkg`, or prints to stdout. Both `debian-update-cli` and the privileged helper
//! protocol share this assessment and plan-verification layer.

use crate::apt::{self, AptCheck, Simulation};
use crate::conffiles::{self, ConffileScan};
use crate::curated::{self, HyprlandLifelineVerdict};
use crate::dpkg::{self, Audit, LockHolder};
use crate::flatpak::{self, FlatpakCheck};
use crate::held::{self, JudgeInputs, Judgement};
use crate::kernel::{self, KernelRelease};
use crate::listbugs::{self, BugsCheck};
use crate::mok;
use crate::needrestart::{self, NeedRestartCheck};
use crate::plan::{self, Decision, Mode, PlanEvaluation, PlanFingerprint, PlanInput};
use crate::preflight::{self, Power};
use crate::progress::{
    Bug, Event, Note, Part, Plan, PlanRow, Sink, SkipReason, Step, StepId, Warning,
};
use crate::reboot;
use crate::runner::CommandRunner;
use crate::secureboot::{self, SecureBoot};
use crate::snap::{self, SnapCheck};
use crate::sysroot::SysRoot;
use crate::transitions::FeedResult;
use crate::txlog::{self, SnapshotPresence, TransactionRecord, TxStatus};
use std::collections::BTreeSet;
use std::io;

/// Configuration for [`assess_pre_run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreRunConfig {
    /// Strictness mode for non-protected package removals.
    pub mode: Mode,
    /// Whether read-only network bug feeds (`apt-listbugs`) may be queried.
    pub allow_network_feeds: bool,
    /// Whether to inspect pending system Flatpak updates.
    pub include_flatpak: bool,
    /// Whether to inspect pending Snap refreshes.
    pub include_snap: bool,
    /// Whether AppImage updates are included in the run configuration.
    pub include_appimages: bool,
    /// Minimum battery percentage required when running on battery without mains power.
    pub min_battery_pct: u8,
}

impl Default for PreRunConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Simple,
            allow_network_feeds: true,
            include_flatpak: true,
            include_snap: true,
            include_appimages: false,
            min_battery_pct: preflight::LOW_BATTERY,
        }
    }
}

/// Deterministic high-level outcome of [`assess_pre_run`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreRunVerdict {
    /// `/var/lib/dpkg/updates` holds an unfinished journal; repair is required first.
    NeedsRepairFirst,
    /// Another process holds an APT or dpkg lock.
    LockBusy,
    /// Plan evaluation or Hyprland lifeline guard vetoed the run, simulation failed, or battery is too low.
    BlockedVeto,
    /// Plan evaluation raised one or more [`Decision::Hold`] findings that require explicit override.
    NeedsConsentOverride,
    /// Updates are available and safe to proceed with normal confirmation.
    Ready,
    /// No APT, Flatpak, or Snap updates are pending.
    UpToDate,
}

/// Complete read-only pre-run assessment produced by [`assess_pre_run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreRunAssessment {
    /// Deterministic pre-run verdict.
    pub verdict: PreRunVerdict,
    /// True when `/var/lib/dpkg/updates` contains an unfinished dpkg journal.
    pub dpkg_interrupted: bool,
    /// Processes currently holding APT or dpkg lock files.
    pub lock_holders: Vec<LockHolder>,
    /// Parsed APT simulation (`upgrade --with-new-pkgs`, or RustGuard-verified `full-upgrade`).
    pub simulation: Option<Simulation>,
    /// Selected APT upgrade action (`Action::Upgrade` or RustGuard-verified `Action::FullUpgrade`).
    pub upgrade_action: apt::Action,
    /// RustGuard safe full-upgrade evaluation verdict.
    pub safe_full_upgrade: plan::SafeFullUpgradeVerdict,
    /// D20 plan evaluation of `simulation`, when available.
    pub plan_eval: Option<PlanEvaluation>,
    /// Hyprland session lifeline guard verdict for planned removals, when a simulation succeeded.
    pub hyprland_lifeline: Option<HyprlandLifelineVerdict>,
    /// Canonical SHA-256 fingerprint of `simulation`, when available.
    pub fingerprint: Option<PlanFingerprint>,
    /// Judgements for packages kept back by APT.
    pub held_judgements: Vec<Judgement>,
    /// Release-critical bugs found by `apt-listbugs`, when queried and available.
    pub bugs: Option<Vec<Bug>>,
    /// Pending system Flatpak updates check.
    pub flatpak: FlatpakCheck,
    /// Pending Snap refreshes check.
    pub snap: SnapCheck,
    /// Snapshot hook / snapper presence on the system.
    pub snapshot_presence: SnapshotPresence,
    /// True when mains power is connected or battery charge meets [`PreRunConfig::min_battery_pct`].
    pub battery_ok: bool,
    /// Non-fatal warnings gathered during assessment.
    pub warnings: Vec<String>,
}

/// Runs all read-only pre-run checks and produces a deterministic [`PreRunAssessment`].
///
/// Checks `dpkg::interrupted` and `dpkg::lock_holders` first; when either indicates an unsafe
/// package-database state, returns immediately with [`PreRunVerdict::NeedsRepairFirst`] or
/// [`PreRunVerdict::LockBusy`] without invoking APT, Flatpak, Snap, or bug feeds.
pub fn assess_pre_run(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    cfg: &PreRunConfig,
) -> PreRunAssessment {
    let mut warnings = Vec::new();

    // 1. Check dpkg journal and lock holders before anything else.
    let dpkg_interrupted = match dpkg::interrupted(root) {
        Ok(flag) => flag,
        Err(e) => {
            warnings.push(format!("could not inspect dpkg updates journal: {e}"));
            false
        }
    };

    let lock_holders = match dpkg::lock_holders(root) {
        Ok(holders) => holders,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            warnings.push(format!("could not read /proc/locks: {e}"));
            Vec::new()
        }
    };

    let snapshot_presence = txlog::detect_snapshots(root);
    let battery_ok = check_battery(root, cfg.min_battery_pct, &mut warnings);

    if dpkg_interrupted {
        warnings.push(
            "An earlier dpkg run was interrupted and must be repaired before installing updates."
                .to_owned(),
        );
        return PreRunAssessment {
            verdict: PreRunVerdict::NeedsRepairFirst,
            dpkg_interrupted,
            lock_holders,
            simulation: None,
            upgrade_action: apt::Action::Upgrade,
            safe_full_upgrade: plan::SafeFullUpgradeVerdict::NotNeeded,
            plan_eval: None,
            hyprland_lifeline: None,
            fingerprint: None,
            held_judgements: Vec::new(),
            bugs: None,
            flatpak: FlatpakCheck::NotInstalled,
            snap: SnapCheck::NotInstalled,
            snapshot_presence,
            battery_ok,
            warnings,
        };
    }

    if !lock_holders.is_empty() {
        warnings.push("Another process currently holds the APT or dpkg lock.".to_owned());
        return PreRunAssessment {
            verdict: PreRunVerdict::LockBusy,
            dpkg_interrupted,
            lock_holders,
            simulation: None,
            upgrade_action: apt::Action::Upgrade,
            safe_full_upgrade: plan::SafeFullUpgradeVerdict::NotNeeded,
            plan_eval: None,
            hyprland_lifeline: None,
            fingerprint: None,
            held_judgements: Vec::new(),
            bugs: None,
            flatpak: FlatpakCheck::NotInstalled,
            snap: SnapCheck::NotInstalled,
            snapshot_presence,
            battery_ok,
            warnings,
        };
    }

    // 2. Simulate APT upgrade read-only with RustGuard dynamic safe full-upgrade check.
    let resolved = plan::resolve_dynamic_upgrade_plan(runner);
    let upgrade_action = resolved.action;
    let safe_full_upgrade = resolved.verdict;
    let sim = match resolved.apt {
        AptCheck::Ok(s) => Some(s),
        AptCheck::Failed(msg) | AptCheck::Unknown(msg) => {
            warnings.push(msg);
            None
        }
    };

    // 3. Inspect Flatpak & Snap if enabled.
    let flatpak_check = if cfg.include_flatpak {
        let res = flatpak::updates(runner);
        if let FlatpakCheck::Failed(msg) | FlatpakCheck::Unknown(msg) = &res {
            warnings.push(msg.clone());
        }
        res
    } else {
        FlatpakCheck::NotInstalled
    };

    let snap_check = if cfg.include_snap {
        let res = snap::updates(runner);
        if let SnapCheck::Failed(msg) = &res {
            warnings.push(msg.clone());
        }
        res
    } else {
        SnapCheck::NotInstalled
    };

    // 4. Evaluate kept-back packages, release-critical bugs, D20 desktop/veto guard, and Hyprland lifeline guard.
    let mut held_judgements = Vec::new();
    let mut bugs: Option<Vec<Bug>> = None;
    let mut plan_eval: Option<PlanEvaluation> = None;
    let mut hyprland_lifeline: Option<HyprlandLifelineVerdict> = None;
    let mut fingerprint: Option<PlanFingerprint> = None;

    if let Some(ref simulation) = sim {
        let installed = match dpkg::installed(runner) {
            Ok(pkgs) => pkgs,
            Err(msg) => {
                warnings.push(msg);
                Vec::new()
            }
        };

        if !simulation.kept_back.is_empty() {
            let held_by_user = apt::held(runner).map(|v| v.into_iter().collect::<BTreeSet<_>>());
            let binary_to_source = held::source_map(&installed);
            let feed_note = if cfg.allow_network_feeds {
                "remote release feeds are not fetched during read-only pre-run assessment"
            } else {
                "network feeds disabled by configuration"
            };
            let transitions_feed = FeedResult::Unavailable(feed_note.to_owned());
            let excuses_feed = FeedResult::Unavailable(feed_note.to_owned());
            let phased_packages: BTreeSet<String> = simulation.phased.iter().cloned().collect();
            let judge_inputs = JudgeInputs {
                held_by_user,
                binary_to_source,
                transitions: &transitions_feed,
                excuses: &excuses_feed,
                phased_packages,
                listbugs: None,
            };
            held_judgements = held::judge_all(runner, &simulation.kept_back, &judge_inputs);
        }

        if cfg.allow_network_feeds && !simulation.changes.is_empty() {
            let pairs: Vec<(String, String)> = simulation
                .changes
                .iter()
                .map(|c| (c.name.clone(), c.new.clone()))
                .collect();
            match listbugs::check(runner, &pairs) {
                BugsCheck::Ok(found) => bugs = Some(found),
                BugsCheck::NotInstalled => {}
                BugsCheck::Failed(msg) => warnings.push(msg),
            }
        }

        let bug_slice = bugs.as_deref().unwrap_or(&[]);
        let effective_mode = if matches!(upgrade_action, apt::Action::FullUpgrade) {
            Mode::Expert
        } else {
            cfg.mode
        };
        let mut eval = plan::evaluate(&PlanInput {
            simulation,
            installed: &installed,
            dpkg_interrupted,
            bugs: bug_slice,
            held: &held_judgements,
            mode: effective_mode,
        });

        let removed_names: Vec<&str> = simulation
            .removals
            .iter()
            .map(|r| {
                r.name
                    .split_once(':')
                    .map_or(r.name.as_str(), |(base, _)| base)
            })
            .collect();
        let lifeline = curated::check_hyprland_plan_lifeline(&installed, &removed_names);
        if lifeline.blocked {
            for violation in &lifeline.violations {
                warnings.push(violation.clone());
            }
            if let Some(advice) = &lifeline.advice {
                warnings.push(advice.clone());
            }
            let mut detail = lifeline.violations.join(" ");
            if let Some(advice) = &lifeline.advice {
                detail.push(' ');
                detail.push_str(advice);
            }
            let summary = lifeline.violations.first().cloned().unwrap_or_else(|| {
                "The update plan would remove a protected Hyprland session lifeline component, so nothing will be changed."
                    .to_owned()
            });
            eval.findings.push(plan::PlanFinding {
                decision: Decision::Veto,
                category: plan::FindingCategory::DesktopMetapackageRemoval,
                packages: lifeline.affected_protected.clone(),
                summary: summary.clone(),
                detail,
            });
            if eval.overall < Decision::Veto {
                eval.overall = Decision::Veto;
                eval.summary = summary;
            }
        }
        hyprland_lifeline = Some(lifeline);

        fingerprint = Some(eval.fingerprint.clone());
        plan_eval = Some(eval);
    }

    let verdict = compute_verdict(
        dpkg_interrupted,
        &lock_holders,
        battery_ok,
        sim.as_ref(),
        plan_eval.as_ref(),
        hyprland_lifeline.as_ref(),
        &flatpak_check,
        &snap_check,
    );

    PreRunAssessment {
        verdict,
        dpkg_interrupted,
        lock_holders,
        simulation: sim,
        upgrade_action,
        safe_full_upgrade,
        plan_eval,
        hyprland_lifeline,
        fingerprint,
        held_judgements,
        bugs,
        flatpak: flatpak_check,
        snap: snap_check,
        snapshot_presence,
        battery_ok,
        warnings,
    }
}

fn check_battery(root: &SysRoot, min_battery_pct: u8, warnings: &mut Vec<String>) -> bool {
    match preflight::power(root) {
        Power::Battery(Some(pct)) if pct < min_battery_pct => {
            warnings.push(format!(
                "Battery charge is {pct}%, below the {min_battery_pct}% minimum required to install updates safely."
            ));
            false
        }
        _ => true,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_verdict(
    dpkg_interrupted: bool,
    lock_holders: &[LockHolder],
    battery_ok: bool,
    simulation: Option<&Simulation>,
    plan_eval: Option<&PlanEvaluation>,
    hyprland_lifeline: Option<&HyprlandLifelineVerdict>,
    flatpak_check: &FlatpakCheck,
    snap_check: &SnapCheck,
) -> PreRunVerdict {
    if dpkg_interrupted {
        return PreRunVerdict::NeedsRepairFirst;
    }
    if !lock_holders.is_empty() {
        return PreRunVerdict::LockBusy;
    }
    if !battery_ok {
        return PreRunVerdict::BlockedVeto;
    }
    let (Some(sim), Some(eval)) = (simulation, plan_eval) else {
        return PreRunVerdict::BlockedVeto;
    };
    if hyprland_lifeline.is_some_and(|v| v.blocked) {
        return PreRunVerdict::BlockedVeto;
    }

    match eval.overall {
        Decision::Veto => PreRunVerdict::BlockedVeto,
        Decision::Hold => PreRunVerdict::NeedsConsentOverride,
        Decision::Allow | Decision::Warn => {
            let has_apt = !sim.is_empty();
            let has_flatpak = matches!(flatpak_check, FlatpakCheck::Ok(refs) if !refs.is_empty());
            let has_snap = matches!(
                snap_check,
                SnapCheck::Ok(snaps) | SnapCheck::Unverified(snaps) if !snaps.is_empty()
            );
            if has_apt || has_flatpak || has_snap {
                PreRunVerdict::Ready
            } else {
                PreRunVerdict::UpToDate
            }
        }
    }
}

/// Converts a [`PreRunAssessment`] into [`progress::Plan`] rows for a [`progress::Sink`].
pub fn build_plan(assessment: &PreRunAssessment) -> Plan {
    let mut rows = Vec::new();
    let lifeline_blocked = assessment
        .hyprland_lifeline
        .as_ref()
        .is_some_and(|v| v.blocked);

    if let Some(sim) = &assessment.simulation {
        let apt_count = sim.changes.len() + sim.removals.len();
        if apt_count > 0 {
            let detail = if sim.removals.is_empty() {
                None
            } else if lifeline_blocked {
                Some(format!(
                    "{} to remove; blocked by Hyprland lifeline guard",
                    sim.removals.len()
                ))
            } else {
                Some(format!("{} to remove", sim.removals.len()))
            };
            rows.push(PlanRow {
                part: Part::Apt,
                count: apt_count,
                detail,
            });
        }

        let kernels: Vec<&str> = sim
            .changes
            .iter()
            .filter_map(|c| kernel_release_from_pkg(&c.name))
            .collect();
        if !kernels.is_empty() {
            rows.push(PlanRow {
                part: Part::Kernel,
                count: kernels.len(),
                detail: kernels.last().map(|v| (*v).to_owned()),
            });
        }

        if !sim.kept_back.is_empty() {
            rows.push(PlanRow {
                part: Part::Held,
                count: sim.kept_back.len(),
                detail: None,
            });
        }
    }

    if let FlatpakCheck::Ok(refs) = &assessment.flatpak
        && !refs.is_empty()
    {
        rows.push(PlanRow {
            part: Part::Flatpak,
            count: refs.len(),
            detail: None,
        });
    }

    if let SnapCheck::Ok(snaps) | SnapCheck::Unverified(snaps) = &assessment.snap
        && !snaps.is_empty()
    {
        rows.push(PlanRow {
            part: Part::Snap,
            count: snaps.len(),
            detail: None,
        });
    }

    Plan {
        rows,
        switched_off: Vec::new(),
    }
}

fn kernel_release_from_pkg(name: &str) -> Option<&str> {
    let base = name.split_once(':').map_or(name, |(b, _)| b);
    let rest = base.strip_prefix("linux-image-")?;
    if rest.starts_with(|c: char| c.is_ascii_digit()) && !base.ends_with("-dbg") {
        Some(rest)
    } else {
        None
    }
}

/// Structured error returned by [`verify_before_root_detailed`] when a pre-root plan check fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreRootCheckError {
    /// The read-only `apt-get -s upgrade` re-simulation could not run or failed.
    SimulationFailed(String),
    /// The fresh simulation no longer matches the approved [`PlanFingerprint`].
    PlanDrifted {
        /// The structured D20 drift finding.
        finding: Box<plan::PlanFinding>,
        /// The newly simulated plan that differed from the approved fingerprint.
        current: Box<Simulation>,
    },
}

impl PreRootCheckError {
    /// Formats a plain English error message suitable for logs and helper responses.
    pub fn into_message(self) -> String {
        match self {
            PreRootCheckError::SimulationFailed(msg) => msg,
            PreRootCheckError::PlanDrifted { finding, .. } => {
                format!("{} ({})", finding.summary, finding.detail)
            }
        }
    }
}

/// Re-runs read-only APT simulation for `action` and enforces [`plan::verify_drift`] against
/// `approved`, returning a structured [`PreRootCheckError`] so CLI and GUI callers can distinguish
/// simulation failures from plan drift without string matching.
pub fn verify_before_root_for_action(
    approved: &PlanFingerprint,
    action: &apt::Action,
    runner: &dyn CommandRunner,
) -> Result<Simulation, PreRootCheckError> {
    let sim = match apt::simulate(runner, action) {
        AptCheck::Ok(s) => s,
        AptCheck::Failed(msg) | AptCheck::Unknown(msg) => {
            return Err(PreRootCheckError::SimulationFailed(msg));
        }
    };
    if let Err(finding) = plan::verify_drift(approved, &sim) {
        return Err(PreRootCheckError::PlanDrifted {
            finding: Box::new(finding),
            current: Box::new(sim),
        });
    }
    Ok(sim)
}

/// Re-runs read-only `apt-get -s upgrade --with-new-pkgs` and enforces [`plan::verify_drift`]
/// against `approved`.
pub fn verify_before_root_detailed(
    approved: &PlanFingerprint,
    runner: &dyn CommandRunner,
) -> Result<Simulation, PreRootCheckError> {
    verify_before_root_for_action(approved, &apt::Action::Upgrade, runner)
}

/// Re-runs read-only `apt-get -s upgrade` and enforces [`plan::verify_drift`] against `approved`
/// before any privileged execution may begin.
pub fn verify_before_root(
    approved: &PlanFingerprint,
    runner: &dyn CommandRunner,
) -> Result<Simulation, String> {
    verify_before_root_detailed(approved, runner).map_err(PreRootCheckError::into_message)
}

/// Configuration for [`assess_post_run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostRunConfig {
    /// Transaction identifier for the history record.
    pub tx_id: String,
    /// UTC start timestamp (ISO 8601) of the transaction.
    pub started_utc: String,
    /// Optional UTC finish timestamp (ISO 8601) of the transaction.
    pub finished_utc: Option<String>,
    /// Human-readable snapshot status note stored in [`TransactionRecord`].
    pub snapshot_note: String,
    /// The simulation that was planned for this run, used for reboot heuristics and deltas.
    pub planned_sim: Option<Simulation>,
    /// Whether the running kernel's `/lib/modules/<release>` existed before the install step.
    pub running_modules_before: Option<bool>,
    /// True when the privileged install step reported success.
    pub run_ok: bool,
}

/// Aggregated read-only post-run assessment produced by [`assess_post_run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostRunAssessment {
    /// Result of `dpkg --audit`.
    pub dpkg_audit: Audit,
    /// D26 configuration file artifact scan under `/etc` (metadata only; sensitive files are never read).
    pub conffiles: ConffileScan,
    /// Total count of discovered `.dpkg-*` / `.ucf-*` configuration artifacts.
    pub conffile_count: usize,
    /// Count of sensitive authentication/security configuration artifacts (contents never exposed).
    pub sensitive_conffile_count: usize,
    /// Result of `needrestart -b`.
    pub needrestart: NeedRestartCheck,
    /// Open user applications still mapping deleted shared libraries (I91).
    pub user_apps_with_old_libs: Vec<String>,
    /// Running kernel release, when readable.
    pub running_kernel: Option<KernelRelease>,
    /// Reboot and session-logout assessment (D19).
    pub reboot: reboot::Assessment,
    /// Passive Secure Boot efivar state.
    pub secure_boot: SecureBoot,
    /// Number of out-of-tree DKMS modules needing MOK signing when Secure Boot is enabled.
    pub dkms_modules_needing_signing: Option<usize>,
    /// Transaction record built from `planned_sim` with old -> new deltas, when available.
    pub tx_record: Option<TransactionRecord>,
    /// Non-fatal warnings gathered during post-run assessment.
    pub warnings: Vec<String>,
}

/// Runs all read-only post-run inspections (`dpkg --audit`, D26 conffiles, `needrestart -b`,
/// I91 open user apps, kernel + reboot advice, optional Secure Boot DKMS scan, and transaction
/// record synthesis).
pub fn assess_post_run(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    cfg: &PostRunConfig,
) -> PostRunAssessment {
    let mut warnings = Vec::new();

    // 1. dpkg --audit
    let dpkg_audit = dpkg::audit(runner);
    match &dpkg_audit {
        Audit::Clean => {}
        Audit::Problems(report) => {
            warnings.push(format!(
                "dpkg --audit reported unfinished packages: {report}"
            ));
        }
        Audit::Failed(err) => warnings.push(err.clone()),
    }

    // 2. D26 configuration artifacts under /etc (never reads sensitive auth file contents).
    let conffiles = conffiles::scan_with_owners(root, runner);
    let conffile_count = conffiles.entries.len();
    let sensitive_conffile_count = conffiles.entries.iter().filter(|e| e.sensitive).count();
    warnings.extend(conffiles.warnings.iter().cloned());

    // 3. needrestart -b + I91 open user apps
    let needrestart = needrestart::check(runner);
    if let NeedRestartCheck::Failed(err) = &needrestart {
        warnings.push(err.clone());
    }

    let user_apps_with_old_libs = match preflight::effective_uid(root) {
        Some(uid) => needrestart::user_apps_with_old_libs(root, uid, std::process::id()),
        None => Vec::new(),
    };

    // 4. Kernel & reboot assessment
    let running_kernel = kernel::running(root);
    let upgraded: Vec<String> = cfg
        .planned_sim
        .as_ref()
        .map(|s| s.changes.iter().map(|c| c.name.clone()).collect())
        .unwrap_or_default();
    let nr_report = match &needrestart {
        NeedRestartCheck::Ok(report) => Some(report),
        NeedRestartCheck::NotInstalled | NeedRestartCheck::Failed(_) => None,
    };
    let reboot = reboot::assess(&reboot::Inputs {
        root,
        runner,
        needrestart: nr_report,
        upgraded: &upgraded,
        running_modules_before: cfg.running_modules_before,
    });

    // 5. Optional DKMS module signature count when Secure Boot is enabled.
    let secure_boot = secureboot::secure_boot(root);
    let dkms_modules_needing_signing = if secure_boot == SecureBoot::Enabled {
        let modules = mok::scan_dkms_modules(root, runner, None);
        let unsigned = modules.iter().filter(|m| m.needs_signing()).count();
        if unsigned > 0 {
            warnings.push(format!(
                "{unsigned} out-of-tree DKMS kernel module(s) need MOK signing while Secure Boot is enabled."
            ));
        }
        Some(unsigned)
    } else {
        None
    };

    // 6. Transaction record with old -> new deltas.
    let dpkg_interrupted = dpkg::interrupted(root).unwrap_or(false);
    let tx_record = cfg.planned_sim.as_ref().map(|sim| {
        let mut rec = TransactionRecord::from_simulation(
            &cfg.tx_id,
            &cfg.started_utc,
            &cfg.snapshot_note,
            sim,
        );
        rec.finished_utc = cfg.finished_utc.clone();
        rec.status = if dpkg_interrupted {
            TxStatus::Interrupted
        } else if cfg.run_ok && matches!(dpkg_audit, Audit::Clean) {
            TxStatus::Succeeded
        } else {
            TxStatus::Failed
        };
        rec
    });

    PostRunAssessment {
        dpkg_audit,
        conffiles,
        conffile_count,
        sensitive_conffile_count,
        needrestart,
        user_apps_with_old_libs,
        running_kernel,
        reboot,
        secure_boot,
        dkms_modules_needing_signing,
        tx_record,
        warnings,
    }
}

/// Options controlling how post-run [`progress::Event`] items are emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostRunEmitOptions {
    /// Skip listing services when a reboot is already advised.
    pub skip_needrestart_when_reboot_required: bool,
    /// When true, the caller handles interactive `Step::RestartServices` instead of emitting
    /// `StepSkipped(GateClosed)`.
    pub interactive_service_restart: bool,
    /// When true, emit [`Event::StepStarted`] before [`Event::StepSkipped`] so terminal renderers
    /// can take back the work line cleanly.
    pub start_steps_before_skip: bool,
    /// When true, emit `Note::AppsRestart` only when `needrestart` reported user sessions.
    pub apps_restart_only_with_sessions: bool,
}

impl PostRunEmitOptions {
    /// Non-interactive default used by [`emit_post_run_events`] and GUI summaries.
    pub const fn non_interactive() -> Self {
        Self {
            skip_needrestart_when_reboot_required: false,
            interactive_service_restart: false,
            start_steps_before_skip: false,
            apps_restart_only_with_sessions: false,
        }
    }

    /// Interactive CLI options matching the terminal update run transcript.
    pub const fn interactive_cli() -> Self {
        Self {
            skip_needrestart_when_reboot_required: true,
            interactive_service_restart: true,
            start_steps_before_skip: true,
            apps_restart_only_with_sessions: true,
        }
    }
}

/// Step-completion counts produced by post-run event emitters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PostRunStepCounts {
    /// Number of steps completed with [`Event::StepDone`].
    pub done: usize,
    /// Number of steps skipped with [`Event::StepSkipped`].
    pub skipped: usize,
}

fn alloc_step_id(next_step_id: &mut u32) -> StepId {
    *next_step_id = next_step_id.saturating_add(1);
    StepId(*next_step_id)
}

/// Emits the post-run `needrestart` step and `ServicesListed` events to `sink`.
///
/// Returns `(counts, services_to_restart)` where `services_to_restart` is non-empty when the
/// caller should offer interactive service restarts.
pub fn emit_post_run_needrestart_events(
    post: &PostRunAssessment,
    next_step_id: &mut u32,
    opts: &PostRunEmitOptions,
    sink: &mut dyn Sink,
) -> (PostRunStepCounts, Vec<String>) {
    let mut counts = PostRunStepCounts::default();
    let nr_id = alloc_step_id(next_step_id);
    if opts.start_steps_before_skip {
        sink.event(&Event::StepStarted {
            id: nr_id,
            step: Step::NeedRestart,
        });
    }

    match &post.needrestart {
        NeedRestartCheck::Ok(report) => {
            if opts.skip_needrestart_when_reboot_required && post.reboot.required == Some(true) {
                sink.event(&Event::StepSkipped {
                    id: nr_id,
                    step: Step::NeedRestart,
                    reason: SkipReason::NothingToDo,
                });
                counts.skipped += 1;
                return (counts, Vec::new());
            }

            if !report.services.is_empty() || !report.kept.is_empty() {
                if !opts.start_steps_before_skip {
                    sink.event(&Event::StepStarted {
                        id: nr_id,
                        step: Step::NeedRestart,
                    });
                    sink.event(&Event::ServicesListed {
                        services: report.services.clone(),
                        kept: report.kept.clone(),
                    });
                    sink.event(&Event::StepDone { id: nr_id });
                } else {
                    sink.event(&Event::StepDone { id: nr_id });
                    sink.event(&Event::ServicesListed {
                        services: report.services.clone(),
                        kept: report.kept.clone(),
                    });
                }
                counts.done += 1;

                if !report.services.is_empty() {
                    if opts.interactive_service_restart {
                        return (counts, report.services.clone());
                    }
                    let restart_id = alloc_step_id(next_step_id);
                    sink.event(&Event::StepSkipped {
                        id: restart_id,
                        step: Step::RestartServices {
                            count: report.services.len(),
                        },
                        reason: SkipReason::GateClosed,
                    });
                    counts.skipped += 1;
                }
            } else {
                sink.event(&Event::StepSkipped {
                    id: nr_id,
                    step: Step::NeedRestart,
                    reason: SkipReason::NothingToDo,
                });
                counts.skipped += 1;
            }
        }
        NeedRestartCheck::NotInstalled => {
            sink.event(&Event::StepSkipped {
                id: nr_id,
                step: Step::NeedRestart,
                reason: SkipReason::NotInstalled,
            });
            counts.skipped += 1;
        }
        NeedRestartCheck::Failed(_) => {
            sink.event(&Event::StepSkipped {
                id: nr_id,
                step: Step::NeedRestart,
                reason: SkipReason::Unchecked,
            });
            counts.skipped += 1;
        }
    }

    (counts, Vec::new())
}

/// Emits [`Note::AppsRestart`] when open user applications still map deleted shared libraries.
pub fn emit_post_run_apps_restart(
    post: &PostRunAssessment,
    opts: &PostRunEmitOptions,
    sink: &mut dyn Sink,
) {
    if post.user_apps_with_old_libs.is_empty() {
        return;
    }
    if opts.skip_needrestart_when_reboot_required && post.reboot.required == Some(true) {
        return;
    }
    if opts.apps_restart_only_with_sessions {
        let has_sessions = matches!(
            &post.needrestart,
            NeedRestartCheck::Ok(report) if !report.sessions.is_empty()
        );
        if !has_sessions {
            return;
        }
    }
    sink.event(&Event::Note {
        step: None,
        note: Note::AppsRestart {
            apps: post.user_apps_with_old_libs.clone(),
        },
    });
}

/// Emits the post-run reboot/logout assessment events to `sink`.
pub fn emit_post_run_reboot_events(
    post: &PostRunAssessment,
    next_step_id: &mut u32,
    opts: &PostRunEmitOptions,
    sink: &mut dyn Sink,
) -> PostRunStepCounts {
    let mut counts = PostRunStepCounts::default();
    let reboot_id = alloc_step_id(next_step_id);
    sink.event(&Event::StepStarted {
        id: reboot_id,
        step: Step::Reboot,
    });
    match post.reboot.required {
        Some(true) => {
            if opts.start_steps_before_skip {
                sink.event(&Event::StepDone { id: reboot_id });
                if let Some(why) = post.reboot.primary_why() {
                    sink.event(&Event::RestartAdvice(why));
                }
            } else {
                if let Some(why) = post.reboot.primary_why() {
                    sink.event(&Event::RestartAdvice(why));
                }
                sink.event(&Event::StepDone { id: reboot_id });
            }
            counts.done += 1;
        }
        Some(false) => {
            if opts.start_steps_before_skip {
                sink.event(&Event::StepSkipped {
                    id: reboot_id,
                    step: Step::Reboot,
                    reason: SkipReason::NothingToDo,
                });
                counts.skipped += 1;
                if post.reboot.session_restart_recommended {
                    sink.event(&Event::Note {
                        step: None,
                        note: Note::Logout,
                    });
                }
            } else {
                if post.reboot.session_restart_recommended {
                    sink.event(&Event::Note {
                        step: Some(reboot_id),
                        note: Note::Logout,
                    });
                }
                sink.event(&Event::StepDone { id: reboot_id });
                counts.done += 1;
            }
        }
        None => {
            if opts.start_steps_before_skip {
                sink.event(&Event::StepSkipped {
                    id: reboot_id,
                    step: Step::Reboot,
                    reason: SkipReason::Unchecked,
                });
                counts.skipped += 1;
                sink.event(&Event::Warning {
                    step: None,
                    warning: Warning::RebootUnknown,
                });
            } else {
                sink.event(&Event::Warning {
                    step: Some(reboot_id),
                    warning: Warning::RebootUnknown,
                });
                sink.event(&Event::StepDone { id: reboot_id });
                counts.done += 1;
            }
        }
    }
    counts
}

/// Emits structured post-run [`progress::Event`] items to `sink` without printing to stdout.
pub fn emit_post_run_events(post: &PostRunAssessment, sink: &mut dyn Sink) {
    let mut next_step_id = 0u32;
    let opts = PostRunEmitOptions::non_interactive();

    if matches!(post.dpkg_audit, Audit::Problems(_)) {
        sink.event(&Event::Warning {
            step: None,
            warning: Warning::DpkgInterrupted,
        });
    }

    let _ = emit_post_run_needrestart_events(post, &mut next_step_id, &opts, sink);
    emit_post_run_apps_restart(post, &opts, sink);
    let _ = emit_post_run_reboot_events(post, &mut next_step_id, &opts, sink);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::{RecordingSink, RestartWhy};
    use crate::testkit::fixtures::{Fixture, SID_CONTAINER};
    use crate::testkit::{FakeRunner, TempDir};
    use std::fs;

    fn fixture_ok(stdout: &str) -> Fixture {
        Fixture {
            id: "synthetic".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            code: 0,
        }
    }

    #[test]
    fn clean_sid_upgrade_is_ready_with_plan_and_fingerprint() {
        let tmp = TempDir::new("engine-ready").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::from_capture(SID_CONTAINER)
            .expect("sid capture")
            .not_installed(listbugs::APT_LISTBUGS);

        let cfg = PreRunConfig::default();
        let assessment = assess_pre_run(&root, &fake, &cfg);

        assert_eq!(assessment.verdict, PreRunVerdict::Ready);
        assert!(!assessment.dpkg_interrupted);
        assert!(assessment.lock_holders.is_empty());
        assert!(assessment.battery_ok);
        let sim = assessment.simulation.as_ref().expect("simulation");
        assert_eq!(sim.changes.len(), 7);
        let eval = assessment.plan_eval.as_ref().expect("plan_eval");
        assert_eq!(eval.overall, Decision::Allow);
        let fp = assessment.fingerprint.as_ref().expect("fingerprint");
        assert_eq!(fp, &PlanFingerprint::from_simulation(sim));

        let plan = build_plan(&assessment);
        assert_eq!(
            plan.rows,
            vec![PlanRow {
                part: Part::Apt,
                count: 7,
                detail: None,
            }]
        );

        let verified = verify_before_root(fp, &fake).expect("verify_before_root");
        assert_eq!(verified, *sim);
    }

    #[test]
    fn up_to_date_system_returns_up_to_date() {
        let tmp = TempDir::new("engine-uptodate").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let fake = FakeRunner::new()
            .on(
                &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                fixture_ok(
                    "Reading package lists...\n\
                     0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
                ),
            )
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                fixture_ok("bash\t5.3-4\tamd64\tii \tbash\n"),
            )
            .not_installed(flatpak::FLATPAK)
            .not_installed(snap::SNAP);

        let cfg = PreRunConfig {
            allow_network_feeds: false,
            ..PreRunConfig::default()
        };
        let assessment = assess_pre_run(&root, &fake, &cfg);

        assert_eq!(assessment.verdict, PreRunVerdict::UpToDate);
        assert!(build_plan(&assessment).is_empty());
    }

    #[test]
    fn desktop_metapackage_removal_is_blocked_veto() {
        let tmp = TempDir::new("engine-veto").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let sim_text = "\
The following packages will be REMOVED:
  kde-plasma-desktop task-kde-desktop
0 upgraded, 0 newly installed, 2 to remove and 0 not upgraded.
Remv kde-plasma-desktop [5:162]
Remv task-kde-desktop [3.80]
";
        let fake = FakeRunner::new()
            .on(
                &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                fixture_ok(sim_text),
            )
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                fixture_ok(
                    "kde-plasma-desktop\t5:162\tamd64\tii \tmeta-kde\n\
                     task-kde-desktop\t3.80\tall\tii \ttasksel\n",
                ),
            )
            .not_installed(flatpak::FLATPAK)
            .not_installed(snap::SNAP);

        let cfg = PreRunConfig {
            allow_network_feeds: false,
            ..PreRunConfig::default()
        };
        let assessment = assess_pre_run(&root, &fake, &cfg);

        assert_eq!(assessment.verdict, PreRunVerdict::BlockedVeto);
        let eval = assessment.plan_eval.as_ref().expect("plan_eval");
        assert_eq!(eval.overall, Decision::Veto);
        assert!(
            eval.findings
                .iter()
                .any(|f| f.category == plan::FindingCategory::DesktopMetapackageRemoval)
        );
    }

    #[test]
    fn interrupted_dpkg_journal_returns_needs_repair_first() {
        let tmp = TempDir::new("engine-interrupted").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let updates_dir = root.path(dpkg::UPDATES_DIR);
        fs::create_dir_all(&updates_dir).expect("mkdir updates");
        fs::write(updates_dir.join("0001"), "unfinished\n").expect("write journal");

        let fake = FakeRunner::new();
        let assessment = assess_pre_run(&root, &fake, &PreRunConfig::default());

        assert_eq!(assessment.verdict, PreRunVerdict::NeedsRepairFirst);
        assert!(assessment.dpkg_interrupted);
        assert!(assessment.simulation.is_none());
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn verify_before_root_rejects_drifted_simulation() {
        let original = FakeRunner::from_capture(SID_CONTAINER).expect("sid capture");
        let sim = match apt::simulate(&original, &apt::Action::Upgrade) {
            AptCheck::Ok(s) => s,
            other => panic!("unexpected simulation: {other:?}"),
        };
        let approved = PlanFingerprint::from_simulation(&sim);

        let drifted = FakeRunner::new().on(
            &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
            fixture_ok("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"),
        );

        let err = verify_before_root(&approved, &drifted).expect_err("must reject drift");
        assert!(err.contains("changed"), "unexpected error: {err}");
    }

    #[test]
    fn post_run_assessment_and_event_emission_work_end_to_end() {
        let tmp = TempDir::new("engine-post").expect("tmp");
        let root = SysRoot::at(tmp.path());

        // Set up /etc with one regular conffile and one sensitive auth conffile.
        fs::create_dir_all(root.path("/etc/apt")).expect("mkdir etc/apt");
        fs::write(root.path("/etc/apt/apt.conf"), "old\n").expect("write apt.conf");
        fs::write(root.path("/etc/apt/apt.conf.dpkg-dist"), "new\n").expect("write dpkg-dist");
        fs::write(root.path("/etc/shadow"), "SECRET_SHADOW_VALUE\n").expect("write shadow");
        fs::write(root.path("/etc/shadow.dpkg-dist"), "SECRET_DIST_VALUE\n")
            .expect("write shadow.dpkg-dist");

        // Running kernel vs newer kernel in /boot -> Reboot advice.
        fs::create_dir_all(root.path("/proc/sys/kernel")).expect("mkdir proc kernel");
        fs::write(root.path(kernel::OSRELEASE), "6.17.7+deb14-amd64\n").expect("osrelease");
        fs::create_dir_all(root.path("/boot")).expect("mkdir boot");
        fs::write(root.path("/boot/vmlinuz-6.17.7+deb14-amd64"), b"").expect("old k");
        fs::write(root.path("/boot/vmlinuz-6.17.8+deb14-amd64"), b"").expect("new k");

        // I91 open user app with deleted .so file.
        fs::create_dir_all(root.path("/proc/self")).expect("mkdir proc self");
        fs::write(
            root.path("/proc/self/status"),
            "Uid:\t1000\t1000\t1000\t1000\n",
        )
        .expect("self status");
        fs::create_dir_all(root.path("/proc/999999")).expect("mkdir proc app");
        fs::write(
            root.path("/proc/999999/status"),
            "Uid:\t1000\t1000\t1000\t1000\n",
        )
        .expect("app status");
        fs::write(root.path("/proc/999999/comm"), "firefox-esr\n").expect("app comm");
        fs::write(
            root.path("/proc/999999/maps"),
            "7f0000-7f1000 r-xp 00000000 00:01 123 /usr/lib/x86_64-linux-gnu/libnss3.so (deleted)\n",
        )
        .expect("app maps");

        let nr_out = "\
NEEDRESTART-VER: 3.11
NEEDRESTART-KCUR: 6.17.7+deb14-amd64
NEEDRESTART-KEXP: 6.17.8+deb14-amd64
NEEDRESTART-KSTA: 3
NEEDRESTART-SVC: cups.service
NEEDRESTART-SVC: sddm.service
";

        let fake = FakeRunner::new()
            .on(&[dpkg::DPKG, "--audit"], fixture_ok(""))
            .on(
                &[
                    dpkg::DPKG_QUERY,
                    "-S",
                    "--",
                    "/etc/apt/apt.conf",
                    "/etc/shadow",
                ],
                fixture_ok("apt: /etc/apt/apt.conf\n"),
            )
            .on(&[needrestart::NEEDRESTART, "-b"], fixture_ok(nr_out));

        let sim = apt::parse_simulation(
            "Inst bash [5.3-4] (5.3-4+b1 Debian:unstable [amd64])\n\
             1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
        )
        .expect("sim");

        let post_cfg = PostRunConfig {
            tx_id: "tx-20261122-001".to_owned(),
            started_utc: "2026-11-22T14:00:00Z".to_owned(),
            finished_utc: Some("2026-11-22T14:02:00Z".to_owned()),
            snapshot_note: "no snapshot backend configured (ext4)".to_owned(),
            planned_sim: Some(sim),
            running_modules_before: None,
            run_ok: true,
        };

        let post = assess_post_run(&root, &fake, &post_cfg);

        assert_eq!(post.dpkg_audit, Audit::Clean);
        assert_eq!(post.conffile_count, 2);
        assert_eq!(post.sensitive_conffile_count, 1);
        assert_eq!(post.user_apps_with_old_libs, vec!["firefox-esr"]);
        assert_eq!(post.reboot.required, Some(true));
        assert_eq!(post.secure_boot, SecureBoot::Disabled);
        assert_eq!(post.dkms_modules_needing_signing, None);

        // Verify sensitive file contents never leaked into any warning or conffile metadata.
        let debug_repr = format!("{post:?}");
        assert!(!debug_repr.contains("SECRET_SHADOW_VALUE"));
        assert!(!debug_repr.contains("SECRET_DIST_VALUE"));

        let rec = post.tx_record.as_ref().expect("tx_record");
        assert_eq!(rec.status, TxStatus::Succeeded);
        assert_eq!(rec.deltas.len(), 1);
        assert_eq!(rec.deltas[0].name, "bash");
        assert_eq!(rec.deltas[0].old_version.as_deref(), Some("5.3-4"));
        assert_eq!(rec.deltas[0].new_version.as_deref(), Some("5.3-4+b1"));

        let mut sink = RecordingSink::new();
        emit_post_run_events(&post, &mut sink);

        assert!(sink.events.contains(&Event::ServicesListed {
            services: vec!["cups.service".to_owned()],
            kept: vec!["sddm.service".to_owned()],
        }));
        assert!(sink.events.iter().any(|e| matches!(
            e,
            Event::StepSkipped {
                step: Step::RestartServices { count: 1 },
                ..
            }
        )));
        assert!(sink.events.contains(&Event::Note {
            step: None,
            note: Note::AppsRestart {
                apps: vec!["firefox-esr".to_owned()],
            },
        }));
        assert!(
            sink.events
                .contains(&Event::RestartAdvice(RestartWhy::Kernel {
                    newest: "6.17.8+deb14-amd64".to_owned(),
                    running: "6.17.7+deb14-amd64".to_owned(),
                }))
        );
    }

    #[test]
    fn hyprland_lifeline_removal_is_blocked_veto_even_in_expert_mode() {
        let installed_list = "\
hyprland\t0.50.0-1\tamd64\tii \thyprland
hyprlock\t0.8.0-1\tamd64\tii \thyprlock
noctalia\t5.3.0-1~norse1\tamd64\tii \tnoctalia
xdg-desktop-portal-hyprland\t1.3.9-1\tamd64\tii \txdg-desktop-portal-hyprland
hyprpolkitagent\t0.1.2-1\tamd64\tii \thyprpolkitagent
kitty\t0.40.0-1\tamd64\tii \tkitty
";

        for (pkg, expected_fragment) in [
            ("noctalia", "noctalia"),
            ("xdg-desktop-portal-hyprland", "xdg-desktop-portal-hyprland"),
            ("hyprpolkitagent", "polkit"),
            ("kitty", "last lifeline terminal"),
        ] {
            let tmp = TempDir::new("engine-hypr-lifeline").expect("tmp");
            let root = SysRoot::at(tmp.path());
            let sim_text = format!(
                "\
The following packages will be REMOVED:
  {pkg}
0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.
Remv {pkg} [1.0-1]
"
            );
            let fake = FakeRunner::new()
                .on(
                    &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                    fixture_ok(&sim_text),
                )
                .on(
                    &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                    fixture_ok(installed_list),
                )
                .not_installed(flatpak::FLATPAK)
                .not_installed(snap::SNAP);

            let cfg = PreRunConfig {
                mode: Mode::Expert,
                allow_network_feeds: false,
                ..PreRunConfig::default()
            };
            let assessment = assess_pre_run(&root, &fake, &cfg);

            assert_eq!(assessment.verdict, PreRunVerdict::BlockedVeto, "pkg={pkg}");
            let lifeline = assessment
                .hyprland_lifeline
                .as_ref()
                .expect("hyprland_lifeline");
            assert!(lifeline.blocked, "pkg={pkg}");
            assert!(lifeline.wait_one_run_recommended, "pkg={pkg}");
            assert!(
                lifeline
                    .violations
                    .iter()
                    .any(|v| v.contains(expected_fragment)),
                "pkg={pkg}, violations={:?}",
                lifeline.violations
            );
            let eval = assessment.plan_eval.as_ref().expect("plan_eval");
            assert_eq!(eval.overall, Decision::Veto, "pkg={pkg}");

            let plan = build_plan(&assessment);
            assert!(
                plan.rows.iter().any(|r| {
                    r.part == Part::Apt
                        && r.detail
                            .as_deref()
                            .is_some_and(|d| d.contains("Hyprland lifeline guard"))
                }),
                "plan rows should flag Hyprland lifeline guard: {:?}",
                plan.rows
            );
        }
    }

    #[test]
    fn hyprland_lifeline_allows_removing_one_terminal_when_backup_exists() {
        let tmp = TempDir::new("engine-hypr-two-terms").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let installed_list = "\
hyprland\t0.50.0-1\tamd64\tii \thyprland
hyprlock\t0.8.0-1\tamd64\tii \thyprlock
kitty\t0.40.0-1\tamd64\tii \tkitty
foot\t1.20.0-1\tamd64\tii \tfoot
";
        let sim_text = "\
The following packages will be REMOVED:
  kitty
0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.
Remv kitty [0.40.0-1]
";
        let fake = FakeRunner::new()
            .on(
                &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
                fixture_ok(sim_text),
            )
            .on(
                &[dpkg::DPKG_QUERY, "-W", dpkg::QUERY_FORMAT],
                fixture_ok(installed_list),
            )
            .not_installed(flatpak::FLATPAK)
            .not_installed(snap::SNAP);

        let cfg = PreRunConfig {
            mode: Mode::Expert,
            allow_network_feeds: false,
            ..PreRunConfig::default()
        };
        let assessment = assess_pre_run(&root, &fake, &cfg);

        let lifeline = assessment
            .hyprland_lifeline
            .as_ref()
            .expect("hyprland_lifeline");
        assert!(!lifeline.blocked);
        assert_eq!(assessment.verdict, PreRunVerdict::NeedsConsentOverride);
    }

    #[test]
    fn verify_before_root_detailed_distinguishes_drift_from_simulation_failure() {
        let original = FakeRunner::from_capture(SID_CONTAINER).expect("sid capture");
        let sim = match apt::simulate(&original, &apt::Action::Upgrade) {
            AptCheck::Ok(s) => s,
            other => panic!("unexpected simulation: {other:?}"),
        };
        let approved = PlanFingerprint::from_simulation(&sim);

        let drifted = FakeRunner::new().on(
            &[apt::APT_GET, "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
            fixture_ok("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"),
        );
        let drift_err = verify_before_root_detailed(&approved, &drifted).expect_err("must drift");
        assert!(matches!(drift_err, PreRootCheckError::PlanDrifted { .. }));

        let broken = FakeRunner::new().not_installed(apt::APT_GET);
        let sim_err = verify_before_root_detailed(&approved, &broken).expect_err("must fail sim");
        assert!(matches!(sim_err, PreRootCheckError::SimulationFailed(_)));
    }
}
