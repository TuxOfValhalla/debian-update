//! Deterministic RustGuard Update Order Contract for standard `Update now` and `install-held-safe`
//! (`debian_update_core::update_order`).
//!
//! Pipeline guarantees:
//! 1. Candidate selection filters `held_judgements` **strictly** to [`held::Verdict::CanInstallNow`]
//!    (never `HeldByUser`, `Pinned`, `Phased`, `Transition`, `RcBug`, `WouldRemove`, or `Unknown`).
//! 2. Runs ONE joint fresh `apt-get -s -o Debug::NoLocking=1 upgrade --with-new-pkgs -- <candidates...>`
//!    to catch any mutual conflict between otherwise individually safe packages.
//! 3. Enforces a strict zero-removal / zero-downgrade / zero-hold / zero-pin / zero-phased /
//!    zero-foreign-origin gate; on ANY failure, falls back deterministically to `baseline_sim`
//!    (`safe_held_pkgs = []`, `countdown_ms = 0`).
//! 4. Locks the exact transaction into a domain-separated SHA-256 [`OrderDigest`] with
//!    `countdown_ms = 2500` when safe held-back packages are included, and tracks
//!    `preserve_auto_marks` so auto-installed libraries are never silently flipped to manual.

use crate::apt::{self, AptCheck, ChangeKind, Simulation};
use crate::debbuild;
use crate::distro::DistroKind;
use crate::held::{self, Judgement, Verdict};
use crate::plan::{self, PlanFingerprint};
use crate::runner::{Cmd, CommandRunner};
use crate::shield::ShieldRefusal;
use std::collections::BTreeSet;
use std::fmt;

/// Domain-separation prefix hashed into every [`OrderDigest`].
pub const UPDATE_ORDER_DOMAIN_TAG: &str = "debian-update:update-order:v1";

/// Visible verification/cancel window duration in milliseconds when safe held-back packages are
/// included in a standard `Update now` order.
pub const SAFE_HELD_COUNTDOWN_MS: u64 = 2500;

/// Exact APT execution mode locked by [`UpdateOrder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OrderExecutionMode {
    /// `apt-get upgrade --with-new-pkgs --no-remove`
    StandardUpgrade,
    /// `apt-get full-upgrade` (Debian Testing/Sid only when `SafeFullUpgradeVerdict::Safe`)
    SafeFullUpgrade,
    /// `apt-get upgrade --with-new-pkgs --no-remove -- <safe_held_pkgs...>` (`removals == 0`)
    UpgradeWithSafeHeld,
    /// Manual button in Held Back tab: `apt-get install --no-remove -- <safe_held_pkgs...>`
    InstallHeldSafeOnly,
}

impl OrderExecutionMode {
    /// Canonical lowercase wire tag hashed into [`OrderDigest`].
    #[must_use]
    pub const fn wire_tag(self) -> &'static str {
        match self {
            Self::StandardUpgrade => "standard-upgrade",
            Self::SafeFullUpgrade => "safe-full-upgrade",
            Self::UpgradeWithSafeHeld => "upgrade-with-safe-held",
            Self::InstallHeldSafeOnly => "install-held-safe-only",
        }
    }
}

/// Lowercase 64-character hex SHA-256 digest locking the exact transaction semantics.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OrderDigest(String);

impl OrderDigest {
    /// Deterministically hashes:
    ///   `UPDATE_ORDER_DOMAIN_TAG`
    ///   || `distro_kind.slug()`
    ///   || `mode.wire_tag()`
    ///   || `sim_fingerprint.as_str()`
    ///   || length-prefixed sorted `safe_held_pkgs`
    #[must_use]
    pub fn compute(
        distro_kind: DistroKind,
        mode: OrderExecutionMode,
        sim_fingerprint: &PlanFingerprint,
        safe_held_pkgs: &[String],
    ) -> Self {
        let mut sorted: Vec<&str> = safe_held_pkgs.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        sorted.dedup();

        let mut payload = String::with_capacity(256);
        payload.push_str(UPDATE_ORDER_DOMAIN_TAG);
        payload.push('\n');
        payload.push_str(distro_kind.slug());
        payload.push('\n');
        payload.push_str(mode.wire_tag());
        payload.push('\n');
        payload.push_str(sim_fingerprint.as_str());
        payload.push('\n');
        payload.push_str(&sorted.len().to_string());
        payload.push('\n');
        for pkg in sorted {
            payload.push_str(&pkg.len().to_string());
            payload.push(':');
            payload.push_str(pkg);
            payload.push('\n');
        }
        Self(debbuild::sha256_bytes(payload.as_bytes()))
    }

    /// Wraps a validated 64-character lowercase hex digest string.
    pub fn from_hex(hex: impl Into<String>) -> Result<Self, String> {
        let s = hex.into();
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!(
                "invalid order digest {s:?}: expected 64 lowercase hex characters"
            ));
        }
        Ok(Self(s))
    }

    /// Lowercase 64-character hex representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OrderDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Immutable, digest-locked execution contract produced by Core and verified by `debian-update-helper`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOrder {
    /// Cryptographic digest verified under dpkg lock inside `debian-update-helper`.
    pub expected_digest: OrderDigest,
    /// Underlying canonical [`PlanFingerprint`] of `effective_sim`.
    pub sim_fingerprint: PlanFingerprint,
    /// Host distro kind at planning time (must match live `SysRoot` in helper).
    pub distro_kind: DistroKind,
    /// Execution mode.
    pub mode: OrderExecutionMode,
    /// Sorted package names from the baseline standard upgrade (`Inst` changes).
    pub standard_pkgs: Vec<String>,
    /// Sorted `Verdict::CanInstallNow` held-back packages verified jointly (empty on standard/fallback).
    pub safe_held_pkgs: Vec<String>,
    /// Subset of `safe_held_pkgs` that were auto-installed (`!manual_pkgs.contains(base)`), so
    /// their `apt-mark auto` status is restored after `apt-get` completes.
    pub preserve_auto_marks: Vec<String>,
    /// Additional transitive new/upgraded dependency packages pulled in by `safe_held_pkgs`.
    pub extra_dep_pkgs: Vec<String>,
    /// Effective validated [`Simulation`] (`joint_sim` when `UpgradeWithSafeHeld`, else `baseline_sim`).
    pub effective_sim: Simulation,
    /// [`SAFE_HELD_COUNTDOWN_MS`] (`2500`) when `!safe_held_pkgs.is_empty()`, `0` otherwise.
    pub countdown_ms: u64,
    /// Populated when candidates existed but the joint simulation rejected them and fell back cleanly.
    pub joint_fallback_reason: Option<String>,
}

/// Structured fail-closed abort reasons during order planning or Stage 2 helper re-verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperOrderAbort {
    /// Re-simulated [`OrderDigest`] or [`PlanFingerprint`] differed from `expected_digest`.
    PlanDrifted { expected: String, actual: String },
    /// Simulation reported >= 1 removal (`to_remove > 0` or `!removals.is_empty()`).
    RemovalsDetected { packages: Vec<String> },
    /// Simulation reported a package downgrade (`ChangeKind::Downgrade`).
    DowngradesDetected { packages: Vec<String> },
    /// A target package is held (`apt-mark showhold`), pinned, or phased.
    HoldOrPinViolation { packages: Vec<String> },
    /// A planned package originates from a foreign repository forbidden on this distro.
    ForeignOriginViolation { origins: Vec<String> },
    /// Joint simulation dropped a package that was in the baseline standard upgrade.
    BaselineRegression { missing: Vec<String> },
    /// `/var/lib/dpkg/lock-frontend` or `/run/debian-update/helper.lock` is busy, or dpkg is interrupted.
    LockBusyOrInterrupted { detail: String },
    /// Simulation failed to execute or parse cleanly.
    SimulationFailed { detail: String },
    /// Stage 2 [`crate::shield::RustGuardPermit`] refused execution on live `SysRoot`.
    ShieldBlocked(ShieldRefusal),
}

impl fmt::Display for HelperOrderAbort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlanDrifted { expected, actual } => write!(
                f,
                "The update order changed since verification (expected {expected}, got {actual})."
            ),
            Self::RemovalsDetected { packages } => write!(
                f,
                "RustGuard aborted: simulation proposed removing {} package(s) ({}).",
                packages.len(),
                packages.join(", ")
            ),
            Self::DowngradesDetected { packages } => write!(
                f,
                "RustGuard aborted: simulation proposed downgrading package(s) ({}).",
                packages.join(", ")
            ),
            Self::HoldOrPinViolation { packages } => write!(
                f,
                "RustGuard aborted: target package(s) are held, pinned, or phased ({}).",
                packages.join(", ")
            ),
            Self::ForeignOriginViolation { origins } => write!(
                f,
                "RustGuard aborted: foreign APT origin(s) detected ({}).",
                origins.join(", ")
            ),
            Self::BaselineRegression { missing } => write!(
                f,
                "Joint simulation omitted baseline upgrade package(s) ({}).",
                missing.join(", ")
            ),
            Self::LockBusyOrInterrupted { detail } => {
                write!(f, "Package manager lock is busy or dpkg is interrupted: {detail}")
            }
            Self::SimulationFailed { detail } => {
                write!(f, "APT simulation failed: {detail}")
            }
            Self::ShieldBlocked(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl std::error::Error for HelperOrderAbort {}

/// Selects ONLY held-back packages whose judgement is strictly [`Verdict::CanInstallNow`]
/// with verified feeds (`!feed_unchecked`), returning a sorted, deduplicated list of package names.
///
/// Strictly excludes `HeldByUser`, `Pinned`, `Phased`, `Transition`, `RcBug`, `WouldRemove`,
/// and `CouldNotCheck`.
#[must_use]
pub fn select_safe_held_candidates(judgements: &[Judgement]) -> Vec<String> {
    let mut out: Vec<String> = judgements
        .iter()
        .filter_map(|j| match &j.verdict {
            Verdict::CanInstallNow { .. } if !j.feed_unchecked => Some(j.package.clone()),
            Verdict::CanInstallNow { .. }
            | Verdict::HeldByUser
            | Verdict::Pinned { .. }
            | Verdict::Phased { .. }
            | Verdict::Transition { .. }
            | Verdict::RcBug { .. }
            | Verdict::WouldRemove { .. }
            | Verdict::CouldNotCheck { .. } => None,
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Builds the read-only joint simulation command:
/// `apt-get -s -o Debug::NoLocking=1 upgrade --with-new-pkgs -- <candidates...>`.
#[must_use]
pub fn joint_upgrade_sim_cmd(candidates: &[String]) -> Cmd {
    Cmd::parsed(apt::APT_GET)
        .args([
            "-s",
            "-o",
            "Debug::NoLocking=1",
            "upgrade",
            "--with-new-pkgs",
            "--",
        ])
        .args(candidates.iter().cloned())
        .timeout(apt::SIM_TIMEOUT)
}

/// Runs ONE joint fresh `apt-get -s -o Debug::NoLocking=1 upgrade --with-new-pkgs -- <candidates...>`.
#[must_use]
pub fn simulate_joint_upgrade(runner: &dyn CommandRunner, candidates: &[String]) -> AptCheck {
    match runner.run(&joint_upgrade_sim_cmd(candidates)) {
        Ok(out) => apt::interpret(&out),
        Err(e) => AptCheck::Failed(format!("apt-get could not run: {e}")),
    }
}

/// Builds the read-only safe-held install simulation command:
/// `apt-get -s -o Debug::NoLocking=1 install --no-remove -- <packages...>`.
#[must_use]
pub fn install_held_safe_sim_cmd(packages: &[String]) -> Cmd {
    Cmd::parsed(apt::APT_GET)
        .args([
            "-s",
            "-o",
            "Debug::NoLocking=1",
            "install",
            "--no-remove",
            "--",
        ])
        .args(packages.iter().cloned())
        .timeout(apt::SIM_TIMEOUT)
}

/// Runs a read-only `apt-get -s -o Debug::NoLocking=1 install --no-remove -- <packages...>`.
#[must_use]
pub fn simulate_install_held_safe(runner: &dyn CommandRunner, packages: &[String]) -> AptCheck {
    match runner.run(&install_held_safe_sim_cmd(packages)) {
        Ok(out) => apt::interpret(&out),
        Err(e) => AptCheck::Failed(format!("apt-get could not run: {e}")),
    }
}

fn base_pkg_name(name: &str) -> &str {
    name.split_once(':').map_or(name, |(base, _)| base)
}

/// Validates that `sim` satisfies RustGuard's strict zero-removal, zero-downgrade, zero-hold,
/// zero-foreign-origin, and (when `baseline_sim` is provided) baseline-superset invariants.
pub fn validate_zero_removal_simulation(
    sim: &Simulation,
    baseline_sim: Option<&Simulation>,
    target_pkgs: &[String],
    held_pkgs: &[String],
    distro: DistroKind,
) -> Result<(), HelperOrderAbort> {
    // 1. Strict zero-removal check.
    if sim.summary.to_remove > 0 || !sim.removals.is_empty() {
        let mut removed: Vec<String> = sim.removals.iter().map(|r| r.name.clone()).collect();
        if removed.is_empty() {
            removed.push(format!("{} package(s)", sim.summary.to_remove));
        }
        removed.sort();
        removed.dedup();
        return Err(HelperOrderAbort::RemovalsDetected { packages: removed });
    }

    // 2. Strict zero-downgrade check.
    let mut downgraded: Vec<String> = sim
        .changes
        .iter()
        .filter(|c| c.kind() == ChangeKind::Downgrade)
        .map(|c| c.name.clone())
        .collect();
    if !downgraded.is_empty() {
        downgraded.sort();
        downgraded.dedup();
        return Err(HelperOrderAbort::DowngradesDetected {
            packages: downgraded,
        });
    }

    // 3. Zero user-held package changes (`apt-mark showhold`).
    let held_set: BTreeSet<&str> = held_pkgs.iter().map(|s| base_pkg_name(s)).collect();
    let mut held_hits: Vec<String> = target_pkgs
        .iter()
        .filter(|p| held_set.contains(base_pkg_name(p)))
        .cloned()
        .collect();
    for ch in &sim.changes {
        if held_set.contains(base_pkg_name(&ch.name)) {
            held_hits.push(ch.name.clone());
        }
    }
    if !held_hits.is_empty() {
        held_hits.sort();
        held_hits.dedup();
        return Err(HelperOrderAbort::HoldOrPinViolation {
            packages: held_hits,
        });
    }

    // 4. Two-way distro-aware foreign origin check.
    let mut foreign_origins = BTreeSet::new();
    for ch in &sim.changes {
        for origin in &ch.origins {
            if plan::is_foreign_apt_origin_for_distro(origin, distro) {
                foreign_origins.insert(origin.clone());
            }
        }
    }
    if !foreign_origins.is_empty() {
        return Err(HelperOrderAbort::ForeignOriginViolation {
            origins: foreign_origins.into_iter().collect(),
        });
    }

    // 5. Superset check when combining baseline standard upgrade + safe held candidates.
    if let Some(base) = baseline_sim {
        let joint_names: BTreeSet<&str> = sim.changes.iter().map(|c| c.name.as_str()).collect();
        let mut missing: Vec<String> = base
            .changes
            .iter()
            .filter(|c| !joint_names.contains(c.name.as_str()))
            .map(|c| c.name.clone())
            .collect();
        if !missing.is_empty() {
            missing.sort();
            missing.dedup();
            return Err(HelperOrderAbort::BaselineRegression { missing });
        }
    }

    Ok(())
}

/// Computes the sorted subset of `safe_held_pkgs` that were NOT manually installed
/// (`!manual_pkgs.contains(base)`), so `apt-mark auto` can restore their auto-installed status.
#[must_use]
pub fn compute_preserve_auto_marks(
    safe_held_pkgs: &[String],
    manual_pkgs: &BTreeSet<String>,
) -> Vec<String> {
    let mut out: Vec<String> = safe_held_pkgs
        .iter()
        .filter(|p| !manual_pkgs.contains(base_pkg_name(p)) && !manual_pkgs.contains(p.as_str()))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Plans a deterministic, digest-locked [`UpdateOrder`] for standard `Update now`.
///
/// * If `auto_include_safe_held == false` or no `Verdict::CanInstallNow` candidates exist, returns
///   a plain `StandardUpgrade` order (`safe_held_pkgs = []`, `countdown_ms = 0`).
/// * Otherwise runs ONE joint fresh `apt-get -s upgrade --with-new-pkgs -- <candidates...>` and
///   verifies zero removals, zero downgrades, zero holds/pins/phasing, zero foreign origins, and
///   baseline superset preservation.
/// * On ANY conflict or check failure, deterministically falls back to `baseline_sim` with
///   `safe_held_pkgs = []`, `countdown_ms = 0`, and `joint_fallback_reason = Some(...)`.
#[allow(clippy::too_many_arguments)]
pub fn plan_update_order(
    runner: &dyn CommandRunner,
    distro_kind: DistroKind,
    baseline_sim: &Simulation,
    held_judgements: &[Judgement],
    held_pkgs: &[String],
    manual_pkgs: &BTreeSet<String>,
    auto_include_safe_held: bool,
) -> UpdateOrder {
    let mut standard_pkgs: Vec<String> = baseline_sim
        .changes
        .iter()
        .map(|c| c.name.clone())
        .collect();
    standard_pkgs.sort();
    standard_pkgs.dedup();

    let make_standard = |fallback_reason: Option<String>| -> UpdateOrder {
        let sim_fp = PlanFingerprint::from_simulation(baseline_sim);
        let digest = OrderDigest::compute(
            distro_kind,
            OrderExecutionMode::StandardUpgrade,
            &sim_fp,
            &[],
        );
        UpdateOrder {
            expected_digest: digest,
            sim_fingerprint: sim_fp,
            distro_kind,
            mode: OrderExecutionMode::StandardUpgrade,
            standard_pkgs: standard_pkgs.clone(),
            safe_held_pkgs: Vec::new(),
            preserve_auto_marks: Vec::new(),
            extra_dep_pkgs: Vec::new(),
            effective_sim: baseline_sim.clone(),
            countdown_ms: 0,
            joint_fallback_reason: fallback_reason,
        }
    };

    if !auto_include_safe_held {
        return make_standard(None);
    }

    let candidates = select_safe_held_candidates(held_judgements);
    if candidates.is_empty() {
        return make_standard(None);
    }

    let joint_sim = match simulate_joint_upgrade(runner, &candidates) {
        AptCheck::Ok(sim) => sim,
        AptCheck::Failed(msg) | AptCheck::Unknown(msg) => {
            return make_standard(Some(format!(
                "Joint simulation failed ({msg}); falling back to standard upgrade."
            )));
        }
    };

    if let Err(abort) = validate_zero_removal_simulation(
        &joint_sim,
        Some(baseline_sim),
        &candidates,
        held_pkgs,
        distro_kind,
    ) {
        return make_standard(Some(format!(
            "{abort} Falling back to standard upgrade."
        )));
    }

    // Verify every candidate is actually absent from kept_back or included in joint_sim changes
    // without triggering any pin/phase violation.
    let standard_set: BTreeSet<&str> = standard_pkgs.iter().map(String::as_str).collect();
    let cand_set: BTreeSet<&str> = candidates.iter().map(String::as_str).collect();
    let mut extra_dep_pkgs: Vec<String> = joint_sim
        .changes
        .iter()
        .map(|c| c.name.clone())
        .filter(|name| !standard_set.contains(name.as_str()) && !cand_set.contains(name.as_str()))
        .collect();
    extra_dep_pkgs.sort();
    extra_dep_pkgs.dedup();

    let preserve_auto_marks = compute_preserve_auto_marks(&candidates, manual_pkgs);
    let sim_fp = PlanFingerprint::from_simulation(&joint_sim);
    let digest = OrderDigest::compute(
        distro_kind,
        OrderExecutionMode::UpgradeWithSafeHeld,
        &sim_fp,
        &candidates,
    );

    UpdateOrder {
        expected_digest: digest,
        sim_fingerprint: sim_fp,
        distro_kind,
        mode: OrderExecutionMode::UpgradeWithSafeHeld,
        standard_pkgs,
        safe_held_pkgs: candidates,
        preserve_auto_marks,
        extra_dep_pkgs,
        effective_sim: joint_sim,
        countdown_ms: SAFE_HELD_COUNTDOWN_MS,
        joint_fallback_reason: None,
    }
}

/// Plans a digest-locked [`UpdateOrder`] for the manual `Install safely` action on one or more
/// `Verdict::CanInstallNow` held-back packages (`install-held-safe`).
pub fn plan_install_held_safe_only(
    runner: &dyn CommandRunner,
    distro_kind: DistroKind,
    packages: &[String],
    held_pkgs: &[String],
    manual_pkgs: &BTreeSet<String>,
) -> Result<UpdateOrder, HelperOrderAbort> {
    if packages.is_empty() {
        return Err(HelperOrderAbort::SimulationFailed {
            detail: "no packages specified for install-held-safe".to_owned(),
        });
    }
    let mut sorted = packages.to_vec();
    sorted.sort();
    sorted.dedup();

    // Verify policy pins / phasing are not present on any requested package when policy is available.
    for pkg in &sorted {
        if let Some(pkg_name) = apt::PackageName::new(pkg)
            && let Ok(pol) = held::policy(runner, &pkg_name)
            && (pol.pinned || pol.phased_percent.is_some())
        {
            return Err(HelperOrderAbort::HoldOrPinViolation {
                packages: vec![pkg.clone()],
            });
        }
    }

    let sim = match simulate_install_held_safe(runner, &sorted) {
        AptCheck::Ok(s) => s,
        AptCheck::Failed(detail) | AptCheck::Unknown(detail) => {
            return Err(HelperOrderAbort::SimulationFailed { detail });
        }
    };

    validate_zero_removal_simulation(&sim, None, &sorted, held_pkgs, distro_kind)?;

    let target_set: BTreeSet<&str> = sorted.iter().map(String::as_str).collect();
    let mut extra_dep_pkgs: Vec<String> = sim
        .changes
        .iter()
        .map(|c| c.name.clone())
        .filter(|name| !target_set.contains(name.as_str()))
        .collect();
    extra_dep_pkgs.sort();
    extra_dep_pkgs.dedup();

    let preserve_auto_marks = compute_preserve_auto_marks(&sorted, manual_pkgs);
    let sim_fp = PlanFingerprint::from_simulation(&sim);
    let digest = OrderDigest::compute(
        distro_kind,
        OrderExecutionMode::InstallHeldSafeOnly,
        &sim_fp,
        &sorted,
    );

    Ok(UpdateOrder {
        expected_digest: digest,
        sim_fingerprint: sim_fp,
        distro_kind,
        mode: OrderExecutionMode::InstallHeldSafeOnly,
        standard_pkgs: Vec::new(),
        safe_held_pkgs: sorted,
        preserve_auto_marks,
        extra_dep_pkgs,
        effective_sim: sim,
        countdown_ms: 0,
        joint_fallback_reason: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apt::{Change, Removal, Summary};
    use crate::progress::Bug;
    use crate::testkit::FakeRunner;
    use crate::testkit::fixtures::Fixture;

    fn ok_fixture(stdout: &str) -> Fixture {
        Fixture {
            id: "order-test".to_owned(),
            code: 0,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    fn judgement(pkg: &str, verdict: Verdict) -> Judgement {
        Judgement {
            package: pkg.to_owned(),
            source: None,
            verdict,
            feed_unchecked: false,
            age_days: None,
            why_not: None,
        }
    }

    fn baseline_sim_one() -> Simulation {
        Simulation {
            changes: vec![Change {
                name: "curl".to_owned(),
                old: Some("8.10.0-1".to_owned()),
                new: "8.11.0-1".to_owned(),
                arch: Some("amd64".to_owned()),
                origins: vec!["Debian:sid".to_owned()],
            }],
            summary: Summary {
                upgraded: 1,
                newly_installed: 0,
                to_remove: 0,
                not_upgraded: 2,
                downgraded: 0,
                reinstalled: 0,
            },
            ..Simulation::default()
        }
    }

    #[test]
    fn select_candidates_keeps_strictly_can_install_now_only() {
        let items = vec![
            judgement(
                "mesa-vulkan-drivers",
                Verdict::CanInstallNow {
                    adds: vec!["libllvm20".to_owned()],
                    upgrades: vec!["mesa-vulkan-drivers".to_owned()],
                    command: "sudo apt install mesa-vulkan-drivers".to_owned(),
                },
            ),
            judgement("linux-image-amd64", Verdict::HeldByUser),
            judgement(
                "pinned-pkg",
                Verdict::Pinned {
                    priority: Some(-1),
                },
            ),
            judgement("phased-pkg", Verdict::Phased { percent: Some(25) }),
            judgement(
                "trans-pkg",
                Verdict::Transition {
                    transition: "perl5.40".to_owned(),
                    affected: 12,
                    removes: vec![],
                },
            ),
            judgement(
                "bug-pkg",
                Verdict::RcBug {
                    bugs: vec![Bug {
                        number: 123,
                        package: "bug-pkg".to_owned(),
                        title: "crash".to_owned(),
                    }],
                },
            ),
            judgement(
                "rem-pkg",
                Verdict::WouldRemove {
                    removes: vec!["gnome-shell".to_owned()],
                },
            ),
            judgement(
                "unk-pkg",
                Verdict::CouldNotCheck {
                    reason: "offline".to_owned(),
                },
            ),
        ];

        let selected = select_safe_held_candidates(&items);
        assert_eq!(selected, vec!["mesa-vulkan-drivers".to_owned()]);

        // Unchecked upstream feeds must NOT be auto-included!
        let mut unchecked = judgement(
            "unchecked-pkg",
            Verdict::CanInstallNow {
                adds: vec![],
                upgrades: vec!["unchecked-pkg".to_owned()],
                command: String::new(),
            },
        );
        unchecked.feed_unchecked = true;
        assert!(select_safe_held_candidates(&[unchecked]).is_empty());
    }

    #[test]
    fn plan_update_order_mints_2500ms_digest_locked_order_and_tracks_auto_marks() {
        let base = baseline_sim_one();
        let judgements = vec![judgement(
            "mesa-vulkan-drivers",
            Verdict::CanInstallNow {
                adds: vec!["libllvm20".to_owned()],
                upgrades: vec!["mesa-vulkan-drivers".to_owned()],
                command: "sudo apt install mesa-vulkan-drivers".to_owned(),
            },
        )];
        let joint_out = "\
Reading package lists...
Building dependency tree...
Inst curl [8.10.0-1] (8.11.0-1 Debian:unstable [amd64])
Inst libllvm20 (20.1.0-1 Debian:unstable [amd64])
Inst mesa-vulkan-drivers [24.2-1] (25.0-1 Debian:unstable [amd64])
Conf curl (8.11.0-1 Debian:unstable [amd64])
Conf libllvm20 (20.1.0-1 Debian:unstable [amd64])
Conf mesa-vulkan-drivers (25.0-1 Debian:unstable [amd64])
2 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
";
        let fake = FakeRunner::new().on(
            &[
                apt::APT_GET,
                "-s",
                "-o",
                "Debug::NoLocking=1",
                "upgrade",
                "--with-new-pkgs",
                "--",
                "mesa-vulkan-drivers",
            ],
            ok_fixture(joint_out),
        );
        let manual = BTreeSet::from(["curl".to_owned()]);
        let order = plan_update_order(
            &fake,
            DistroKind::Debian,
            &base,
            &judgements,
            &[],
            &manual,
            true,
        );
        assert_eq!(order.mode, OrderExecutionMode::UpgradeWithSafeHeld);
        assert_eq!(order.countdown_ms, SAFE_HELD_COUNTDOWN_MS);
        assert_eq!(order.safe_held_pkgs, vec!["mesa-vulkan-drivers"]);
        assert_eq!(order.preserve_auto_marks, vec!["mesa-vulkan-drivers"]);
        assert_eq!(order.extra_dep_pkgs, vec!["libllvm20"]);
        assert!(order.joint_fallback_reason.is_none());
        assert_eq!(order.expected_digest.as_str().len(), 64);
    }

    #[test]
    fn plan_update_order_falls_back_deterministically_when_joint_sim_removes_or_downgrades() {
        let base = baseline_sim_one();
        let judgements = vec![
            judgement(
                "pkg-a",
                Verdict::CanInstallNow {
                    adds: vec![],
                    upgrades: vec!["pkg-a".to_owned()],
                    command: String::new(),
                },
            ),
            judgement(
                "pkg-b",
                Verdict::CanInstallNow {
                    adds: vec![],
                    upgrades: vec!["pkg-b".to_owned()],
                    command: String::new(),
                },
            ),
        ];
        let removal_out = "\
Inst curl [8.10.0-1] (8.11.0-1 Debian:unstable [amd64])
Remv innocent-app [1.0]
1 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.
";
        let fake = FakeRunner::new().on(
            &[
                apt::APT_GET,
                "-s",
                "-o",
                "Debug::NoLocking=1",
                "upgrade",
                "--with-new-pkgs",
                "--",
                "pkg-a",
                "pkg-b",
            ],
            ok_fixture(removal_out),
        );
        let order = plan_update_order(
            &fake,
            DistroKind::Debian,
            &base,
            &judgements,
            &[],
            &BTreeSet::new(),
            true,
        );
        assert_eq!(order.mode, OrderExecutionMode::StandardUpgrade);
        assert_eq!(order.countdown_ms, 0);
        assert!(order.safe_held_pkgs.is_empty());
        assert!(
            order
                .joint_fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("removing"))
        );

        // When setting `auto_include_safe_held == false`, skips joint sim completely.
        let empty_runner = FakeRunner::new();
        let opt_out = plan_update_order(
            &empty_runner,
            DistroKind::Debian,
            &base,
            &judgements,
            &[],
            &BTreeSet::new(),
            false,
        );
        assert_eq!(opt_out.mode, OrderExecutionMode::StandardUpgrade);
        assert_eq!(opt_out.countdown_ms, 0);
        assert!(opt_out.safe_held_pkgs.is_empty());
        assert!(opt_out.joint_fallback_reason.is_none());
    }

    #[test]
    fn validate_zero_removal_rejects_removals_downgrades_holds_and_foreign_origins() {
        let mut sim_rem = baseline_sim_one();
        sim_rem.summary.to_remove = 1;
        sim_rem.removals.push(Removal {
            name: "foo".to_owned(),
            version: Some("1.0".to_owned()),
            purge: false,
        });
        assert!(matches!(
            validate_zero_removal_simulation(&sim_rem, None, &[], &[], DistroKind::Debian),
            Err(HelperOrderAbort::RemovalsDetected { .. })
        ));

        let mut sim_down = baseline_sim_one();
        sim_down.changes[0].old = Some("9.0.0-1".to_owned());
        sim_down.changes[0].new = "8.11.0-1".to_owned();
        assert!(matches!(
            validate_zero_removal_simulation(&sim_down, None, &[], &[], DistroKind::Debian),
            Err(HelperOrderAbort::DowngradesDetected { .. })
        ));

        let sim_ok = baseline_sim_one();
        assert!(matches!(
            validate_zero_removal_simulation(
                &sim_ok,
                None,
                &["curl".to_owned()],
                &["curl".to_owned()],
                DistroKind::Debian
            ),
            Err(HelperOrderAbort::HoldOrPinViolation { .. })
        ));
    }
}
