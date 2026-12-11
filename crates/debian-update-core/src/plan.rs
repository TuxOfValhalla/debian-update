//! RustGuard plan evaluation, desktop metapackage guard, drift fingerprint, and consent tokens
//! (D20, `docs/PROJECT_PLAN_2.0.md` §4.1).
//!
//! Strictly read-only and pure: this module evaluates already-parsed [`Simulation`], [`dpkg`],
//! [`Bug`], and [`held::Judgement`] data without running any external commands.

use crate::amd;
use crate::apt::{self, Action, AptCheck, ChangeKind, Simulation};
use crate::debver;
use crate::dpkg;
use crate::held::{self, Verdict};
use crate::nvidia;
use crate::progress::Bug;
use crate::runner::CommandRunner;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// NVIDIA transaction coherence context supplied to [`evaluate_with_nvidia`].
pub use crate::nvidia::NvidiaTransactionState as NvidiaTransactionGuard;

/// How strict the plan evaluator is about non-protected package removals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    /// Default safe mode for non-technical users: blocks unexpected app removals and large removal
    /// sets, while pausing small library ABI transitions for confirmation.
    #[default]
    Simple,
    /// Expert mode: pauses non-protected removals for explicit confirmation, while still vetoing
    /// desktop, display-manager, essential-system, interrupted-dpkg, and user-hold violations.
    Expert,
}

/// Overall or per-finding decision produced by [`evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    /// Safe to proceed with normal confirmation.
    Allow,
    /// Safe to proceed, with an informative notice for the user.
    Warn,
    /// Paused until the user explicitly overrides holds.
    Hold,
    /// Blocked; cannot be overridden by [`Consent::approve_overriding_holds`].
    Veto,
}

/// Classification of a single [`PlanFinding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingCategory {
    /// Removal of a desktop environment metapackage or session component.
    DesktopMetapackageRemoval,
    /// Removal of a graphical display manager (login screen).
    DisplayManagerRemoval,
    /// Removal of an essential boot, init, auth, networking, or packaging component.
    EssentialSystemRemoval,
    /// Removal of other packages not covered by the protected categories.
    UnexpectedRemoval,
    /// One or more packages would be downgraded.
    PackageDowngrade,
    /// A known bug affects a package in the update plan.
    ReleaseCriticalBug,
    /// An earlier `dpkg` run was interrupted and must be repaired first.
    InterruptedDpkg,
    /// The simulated plan changed after the user reviewed it.
    PlanDrift,
    /// A package marked as held by the user would be modified.
    UserHeldChanged,
    /// Kept-back packages are waiting on an active transition, phasing, pin, or hold.
    ActiveTransition,
    /// Transaction would pair NVIDIA userspace version `X` with a mismatched (`Y != X`) or missing
    /// kernel module on the running or target default kernel.
    NvidiaVersionMismatch,
    /// Foreign non-Debian APT origins, unauthorized `/etc/ld.so.conf.d/*.conf` drop-ins, or
    /// third-party overwrites of Debian base paths.
    FrankenDebianRisk,
    /// `:amd64` and `:i386` sibling shared libraries diverge in version or soname, or enabling
    /// `:i386` would remove protected `:amd64` desktop or audio packages.
    MultilibSkew,
    /// A `dmem` VRAM booster is planned or installed without required kernel, driver, or desktop
    /// prerequisites.
    DmemVramPrereq,
    /// An APT upgrade shifts `hyprland` across a minor or major version while a local `noctalia`
    /// package is installed.
    NoctaliaHyprlandSkew,
    /// Out-of-tree `amdgpu-dkms` / `amdgpu-core` paired with a CachyOS or `>= 6.14` Debian kernel,
    /// or `mesa-amdgpu-*` from a non-Debian origin.
    AmdGpuDkmsConflict,
    /// `:amd64` and `:i386` core Mesa packages are desynchronized or core Mesa / `libgbm1` would
    /// be accidentally removed.
    MesaMultiarchSkew,
    /// Debian ROCm packages are in an active transition, pull obsolete `libamdhip64-5`, or trigger
    /// an unexpected `rocm-opencl-icd` <-> `mesa-opencl-icd` conflict.
    RocmTransitionBreakage,
    /// Local signing (`sbsign`/`sbctl`/`sign-file`) attempted to overwrite an upstream CachyOS
    /// EAC-signed kernel, bootloader, or module.
    EacSignatureOverwriteVeto,
    /// Host NVIDIA userspace driver version does not match the prebuilt signed EAC kernel module,
    /// or the GPU is `< Maxwell` (`< 580xx`) with no prebuilt EAC module.
    EacNvidiaAbiSkew,
    /// Unsigned out-of-tree DKMS modules or kernel headers conflict with EAC kernel lockdown.
    EacDkmsLockdownConflict,
    /// Host bootloader is unsupported for EAC Linux v2 (or GRUB without experimental opt-in).
    EacUnsupportedBootloader,
    /// LUKS2 TPM2 PCR binding or Windows BitLocker recovery key confirmation is required before
    /// modifying UEFI Secure Boot keys or boot entries.
    EacLuksPcrWarning,
}

/// One concrete issue or notice found while evaluating an update plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanFinding {
    /// Severity of this finding.
    pub decision: Decision,
    /// Category of this finding.
    pub category: FindingCategory,
    /// Affected package names (sorted and deduplicated).
    pub packages: Vec<String>,
    /// One plain-language sentence for non-technical users (no emoji).
    pub summary: String,
    /// Technical detail for logs and expandable views.
    pub detail: String,
}

/// Deterministic canonical SHA-256 fingerprint of a [`Simulation`], independent of slice ordering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanFingerprint(String);

impl PlanFingerprint {
    /// Computes the canonical lowercase-hex SHA-256 digest of `sim`.
    pub fn from_simulation(sim: &Simulation) -> Self {
        let mut entries: Vec<(&str, &str, &str, &str)> =
            Vec::with_capacity(sim.changes.len() + sim.removals.len() + sim.held_changed.len());

        for change in &sim.changes {
            entries.push((
                "inst",
                change.name.as_str(),
                change.old.as_deref().unwrap_or(""),
                change.new.as_str(),
            ));
        }
        for removal in &sim.removals {
            entries.push((
                if removal.purge { "purg" } else { "remv" },
                removal.name.as_str(),
                removal.version.as_deref().unwrap_or(""),
                "",
            ));
        }
        for held_pkg in &sim.held_changed {
            entries.push(("held", held_pkg.as_str(), "", ""));
        }

        entries.sort_unstable();

        let mut hasher = Sha256::new();
        hasher.update(&(entries.len() as u64).to_le_bytes());
        for (action, name, old_ver, new_ver) in entries {
            for field in [action, name, old_ver, new_ver] {
                hasher.update(&(field.len() as u64).to_le_bytes());
                hasher.update(field.as_bytes());
            }
        }
        Self(hasher.finalize_hex())
    }

    /// Returns the lowercase hexadecimal digest string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlanFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Verifies that `current` still matches the previously approved `expected` fingerprint.
///
/// Returns `Err(PlanFinding)` with [`Decision::Veto`] and [`FindingCategory::PlanDrift`] when the
/// simulated plan has drifted.
pub fn verify_drift(expected: &PlanFingerprint, current: &Simulation) -> Result<(), PlanFinding> {
    let actual = PlanFingerprint::from_simulation(current);
    if &actual == expected {
        return Ok(());
    }
    Err(PlanFinding {
        decision: Decision::Veto,
        category: FindingCategory::PlanDrift,
        packages: Vec::new(),
        summary: "The update plan changed after you reviewed it, so nothing will be changed."
            .to_owned(),
        detail: format!(
            "Expected plan fingerprint {}, but the current simulation produced {}.",
            expected.as_str(),
            actual.as_str()
        ),
    })
}

/// All read-only inputs required to evaluate an update plan.
#[derive(Clone, Debug)]
pub struct PlanInput<'a> {
    /// Parsed `apt-get -s` simulation.
    pub simulation: &'a Simulation,
    /// Installed packages from `dpkg-query`.
    pub installed: &'a [dpkg::Package],
    /// True when `/var/lib/dpkg/updates/` contains an unfinished journal.
    pub dpkg_interrupted: bool,
    /// Known bugs from `apt-listbugs`.
    pub bugs: &'a [Bug],
    /// Judgements for kept-back packages from [`crate::held`].
    pub held: &'a [held::Judgement],
    /// Strictness mode for non-protected removals.
    pub mode: Mode,
}

/// Result of evaluating a [`PlanInput`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanEvaluation {
    /// Highest severity decision across [`Self::findings`], or [`Decision::Allow`] when empty.
    pub overall: Decision,
    /// Detailed findings in priority order.
    pub findings: Vec<PlanFinding>,
    /// Canonical fingerprint of the evaluated simulation.
    pub fingerprint: PlanFingerprint,
    /// One plain-language summary sentence for the user (no emoji).
    pub summary: String,
}

/// Proof of user consent bound to a specific [`PlanFingerprint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consent {
    /// Fingerprint of the exact plan the user approved.
    pub fingerprint: PlanFingerprint,
    /// Mode under which consent was granted.
    pub mode: Mode,
    /// True when [`Consent::approve_overriding_holds`] overrode one or more [`Decision::Hold`]
    /// findings.
    pub overrode_holds: bool,
}

impl Consent {
    /// Approves an evaluated plan when `overall <= Decision::Warn`.
    ///
    /// Refuses [`Decision::Hold`] and [`Decision::Veto`] cleanly by returning the highest-severity
    /// blocking finding.
    pub fn approve(eval: &PlanEvaluation) -> Result<Consent, PlanFinding> {
        if let Some(blocker) = highest_finding_at_least(&eval.findings, Decision::Hold) {
            return Err(blocker);
        }
        if eval.overall >= Decision::Hold {
            return Err(PlanFinding {
                decision: eval.overall,
                category: FindingCategory::UnexpectedRemoval,
                packages: Vec::new(),
                summary: eval.summary.clone(),
                detail: format!(
                    "Plan decision {:?} cannot be approved without overriding holds.",
                    eval.overall
                ),
            });
        }
        Ok(Consent {
            fingerprint: eval.fingerprint.clone(),
            mode: Mode::Simple,
            overrode_holds: false,
        })
    }

    /// Approves an evaluated plan while explicitly overriding [`Decision::Hold`] findings.
    ///
    /// Never overrides [`Decision::Veto`], [`FindingCategory::InterruptedDpkg`],
    /// [`FindingCategory::PlanDrift`], [`FindingCategory::NvidiaVersionMismatch`],
    /// [`FindingCategory::FrankenDebianRisk`], [`FindingCategory::AmdGpuDkmsConflict`],
    /// [`FindingCategory::EacSignatureOverwriteVeto`], [`FindingCategory::EacNvidiaAbiSkew`],
    /// or [`FindingCategory::EacUnsupportedBootloader`].
    pub fn approve_overriding_holds(eval: &PlanEvaluation) -> Result<Consent, PlanFinding> {
        if let Some(blocker) = eval
            .findings
            .iter()
            .filter(|f| {
                f.decision == Decision::Veto
                    || matches!(
                        f.category,
                        FindingCategory::InterruptedDpkg
                            | FindingCategory::PlanDrift
                            | FindingCategory::NvidiaVersionMismatch
                            | FindingCategory::FrankenDebianRisk
                            | FindingCategory::AmdGpuDkmsConflict
                            | FindingCategory::EacSignatureOverwriteVeto
                            | FindingCategory::EacNvidiaAbiSkew
                            | FindingCategory::EacUnsupportedBootloader
                    )
            })
            .max_by_key(|f| f.decision)
        {
            return Err(blocker.clone());
        }
        if eval.overall >= Decision::Veto {
            return Err(PlanFinding {
                decision: Decision::Veto,
                category: FindingCategory::UnexpectedRemoval,
                packages: Vec::new(),
                summary: eval.summary.clone(),
                detail: "A vetoed plan cannot be overridden.".to_owned(),
            });
        }
        let has_hold = eval.overall == Decision::Hold
            || eval.findings.iter().any(|f| f.decision == Decision::Hold);
        Ok(Consent {
            fingerprint: eval.fingerprint.clone(),
            mode: if has_hold { Mode::Expert } else { Mode::Simple },
            overrode_holds: has_hold,
        })
    }
}

fn highest_finding_at_least(findings: &[PlanFinding], min: Decision) -> Option<PlanFinding> {
    findings
        .iter()
        .filter(|f| f.decision >= min)
        .max_by_key(|f| f.decision)
        .cloned()
}

/// Protected desktop metapackages and session packages.
const PROTECTED_DESKTOP: &[&str] = &[
    "kde-plasma-desktop",
    "kde-standard",
    "kde-full",
    "plasma-desktop",
    "plasma-workspace",
    "kwin-wayland",
    "kwin-x11",
    "gnome",
    "gnome-core",
    "gnome-shell",
    "gnome-session",
    "xfce4",
    "xfce4-session",
    "cinnamon",
    "cinnamon-desktop-environment",
    "mate-desktop-environment",
    "lxqt",
    "lxqt-core",
    "hyprland",
    "sway",
];

/// Protected graphical display managers.
const PROTECTED_DISPLAY_MANAGERS: &[&str] = &[
    "sddm", "gdm3", "lightdm", "ly", "greetd", "lxdm", "xdm", "slim",
];

/// Protected essential, boot, authentication, networking, and packaging components.
const PROTECTED_ESSENTIAL: &[&str] = &[
    "systemd",
    "systemd-sysv",
    "init",
    "dbus",
    "dbus-broker",
    "dbus-daemon",
    "sudo",
    "polkitd",
    "network-manager",
    "dpkg",
    "apt",
    "libc6",
    "base-files",
    "grub-efi-amd64",
    "grub-pc",
    "grub-common",
    "shim-signed",
    "linux-image-amd64",
];

/// Minimum number of non-protected removals that triggers a [`Decision::Veto`] in [`Mode::Simple`].
const SIMPLE_MODE_REMOVAL_VETO_THRESHOLD: usize = 5;

/// Strips an optional `:arch` suffix (`sddm:amd64` -> `sddm`).
fn normalize_package_name(name: &str) -> &str {
    name.split_once(':').map_or(name, |(base, _)| base)
}

fn is_protected_desktop(base: &str) -> bool {
    PROTECTED_DESKTOP.contains(&base)
        || base == "task-desktop"
        || (base.starts_with("task-") && base.ends_with("-desktop"))
}

fn is_protected_display_manager(base: &str) -> bool {
    PROTECTED_DISPLAY_MANAGERS.contains(&base)
}

fn is_protected_essential(base: &str) -> bool {
    PROTECTED_ESSENTIAL.contains(&base)
}

fn is_library_package(base: &str) -> bool {
    base.starts_with("lib")
}

/// Classifies a bug's severity from its title.
///
/// `apt-listbugs` queries release-critical severities (`critical`, `grave`, `serious`) by default
/// and [`Bug`] carries no separate severity field. Any explicit RC word yields `true`; an explicit
/// lower-severity word (`important`, `normal`, `minor`, `wishlist`) without an RC word yields
/// `false`; otherwise it defaults safely to `true` (RC).
fn is_release_critical_bug(bug: &Bug) -> bool {
    let mut saw_lower = false;
    for word in bug.title.split(|c: char| !c.is_ascii_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        if word.eq_ignore_ascii_case("critical")
            || word.eq_ignore_ascii_case("grave")
            || word.eq_ignore_ascii_case("serious")
        {
            return true;
        }
        if word.eq_ignore_ascii_case("important")
            || word.eq_ignore_ascii_case("normal")
            || word.eq_ignore_ascii_case("minor")
            || word.eq_ignore_ascii_case("wishlist")
        {
            saw_lower = true;
        }
    }
    !saw_lower
}

/// Evaluates an update simulation and surrounding system signals into a [`PlanEvaluation`].
pub fn evaluate(input: &PlanInput<'_>) -> PlanEvaluation {
    let sim = input.simulation;
    let fingerprint = PlanFingerprint::from_simulation(sim);
    let mut findings = Vec::new();

    // 1. Interrupted dpkg journal always vetoes.
    if input.dpkg_interrupted {
        findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::InterruptedDpkg,
            packages: Vec::new(),
            summary:
                "The last update did not finish, so it must be repaired before installing new updates."
                    .to_owned(),
            detail:
                "dpkg has an unfinished journal in /var/lib/dpkg/updates and requires repair before any new package changes."
                    .to_owned(),
        });
    }

    // 2. Partition removals into protected categories vs remaining removals.
    let mut desktop_removed = BTreeSet::new();
    let mut dm_removed = BTreeSet::new();
    let mut essential_removed = BTreeSet::new();
    let mut other_removed = BTreeSet::new();

    for rem in &sim.removals {
        let base = normalize_package_name(&rem.name);
        if is_protected_desktop(base) {
            desktop_removed.insert(rem.name.clone());
        } else if is_protected_display_manager(base) {
            dm_removed.insert(rem.name.clone());
        } else if is_protected_essential(base) {
            essential_removed.insert(rem.name.clone());
        } else {
            other_removed.insert(rem.name.clone());
        }
    }

    if !desktop_removed.is_empty() {
        let pkgs: Vec<String> = desktop_removed.into_iter().collect();
        findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::DesktopMetapackageRemoval,
            detail: format!(
                "Protected desktop package(s) scheduled for removal: {}",
                pkgs.join(", ")
            ),
            summary: "This update would remove your desktop environment, so it has been blocked."
                .to_owned(),
            packages: pkgs,
        });
    }

    if !dm_removed.is_empty() {
        let pkgs: Vec<String> = dm_removed.into_iter().collect();
        findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::DisplayManagerRemoval,
            detail: format!(
                "Protected display manager(s) scheduled for removal: {}",
                pkgs.join(", ")
            ),
            summary: "This update would remove your login screen, so it has been blocked."
                .to_owned(),
            packages: pkgs,
        });
    }

    if !essential_removed.is_empty() {
        let pkgs: Vec<String> = essential_removed.into_iter().collect();
        findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::EssentialSystemRemoval,
            detail: format!(
                "Essential system package(s) scheduled for removal: {}",
                pkgs.join(", ")
            ),
            summary: "This update would remove essential system software, so it has been blocked."
                .to_owned(),
            packages: pkgs,
        });
    }

    // 3. User-held packages changed by the plan.
    if !sim.held_changed.is_empty() {
        let pkgs: Vec<String> = sim
            .held_changed
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let summary = if pkgs.len() == 1 {
            "This update would change a package you marked to hold, so it has been blocked."
                .to_owned()
        } else {
            "This update would change packages you marked to hold, so it has been blocked."
                .to_owned()
        };
        findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::UserHeldChanged,
            detail: format!(
                "User-held package(s) would be modified: {}",
                pkgs.join(", ")
            ),
            summary,
            packages: pkgs,
        });
    }

    // 4. Non-protected removals.
    if !other_removed.is_empty() {
        let pkgs: Vec<String> = other_removed.into_iter().collect();
        let all_libs = pkgs
            .iter()
            .all(|p| is_library_package(normalize_package_name(p)));
        let installs_new_lib = sim.changes.iter().any(|c| {
            c.kind() == ChangeKind::New && is_library_package(normalize_package_name(&c.name))
        });
        let is_pure_lib_transition = all_libs && installs_new_lib;

        let decision = match input.mode {
            Mode::Simple => {
                if !all_libs || pkgs.len() >= SIMPLE_MODE_REMOVAL_VETO_THRESHOLD {
                    Decision::Veto
                } else {
                    Decision::Hold
                }
            }
            Mode::Expert => Decision::Hold,
        };

        let installed_map: BTreeMap<&str, &dpkg::Package> = input
            .installed
            .iter()
            .filter(|p| p.is_installed())
            .map(|p| (normalize_package_name(&p.name), p))
            .collect();
        let notable_installed: Vec<String> = pkgs
            .iter()
            .filter_map(|name| {
                let base = normalize_package_name(name);
                let pkg = installed_map.get(base)?;
                if is_library_package(base) {
                    None
                } else {
                    Some(format!("{} ({})", pkg.name, pkg.version))
                }
            })
            .collect();

        let summary = if decision == Decision::Veto {
            if !all_libs {
                "This update would remove installed applications, so it has been blocked."
                    .to_owned()
            } else {
                format!(
                    "This update would remove {} packages, so it has been blocked in simple mode.",
                    pkgs.len()
                )
            }
        } else if is_pure_lib_transition {
            "This update replaces old library packages as part of a library transition and needs confirmation."
                .to_owned()
        } else {
            "This update would remove existing packages and needs your confirmation.".to_owned()
        };

        let mut detail = if is_pure_lib_transition {
            format!(
                "Library ABI transition removal(s) ({} removed, new lib* package(s) added): {}",
                pkgs.len(),
                pkgs.join(", ")
            )
        } else {
            format!(
                "Non-protected package(s) scheduled for removal ({}): {}",
                pkgs.len(),
                pkgs.join(", ")
            )
        };
        if !notable_installed.is_empty() {
            detail.push_str("; installed non-library package(s): ");
            detail.push_str(&notable_installed.join(", "));
        }

        findings.push(PlanFinding {
            decision,
            category: FindingCategory::UnexpectedRemoval,
            packages: pkgs,
            summary,
            detail,
        });
    }

    // 5. Package downgrades.
    let downgrades: Vec<(&str, &str, &str)> = sim
        .changes
        .iter()
        .filter(|c| c.kind() == ChangeKind::Downgrade)
        .map(|c| {
            (
                c.name.as_str(),
                c.old.as_deref().unwrap_or("?"),
                c.new.as_str(),
            )
        })
        .collect();
    if !downgrades.is_empty() {
        let pkgs: Vec<String> = downgrades
            .iter()
            .map(|(name, _, _)| (*name).to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let detail_items: Vec<String> = downgrades
            .iter()
            .map(|(name, old, new)| format!("{name} ({old} -> {new})"))
            .collect();
        let summary = if pkgs.len() == 1 {
            "This update would downgrade a package to an older version and needs confirmation."
                .to_owned()
        } else {
            "This update would downgrade packages to older versions and needs confirmation."
                .to_owned()
        };
        findings.push(PlanFinding {
            decision: Decision::Hold,
            category: FindingCategory::PackageDowngrade,
            packages: pkgs,
            summary,
            detail: format!("Downgrade(s) planned: {}", detail_items.join(", ")),
        });
    }

    // 6. Known bugs matching packages in sim.changes.
    if !input.bugs.is_empty() && !sim.changes.is_empty() {
        let planned_bases: BTreeSet<&str> = sim
            .changes
            .iter()
            .map(|c| normalize_package_name(&c.name))
            .collect();

        let mut rc_bugs = Vec::new();
        let mut minor_bugs = Vec::new();

        for bug in input.bugs {
            let base = normalize_package_name(&bug.package);
            if !planned_bases.contains(base) {
                continue;
            }
            if is_release_critical_bug(bug) {
                rc_bugs.push(bug);
            } else {
                minor_bugs.push(bug);
            }
        }

        if !rc_bugs.is_empty() {
            let pkgs: Vec<String> = rc_bugs
                .iter()
                .map(|b| normalize_package_name(&b.package).to_owned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let items: Vec<String> = rc_bugs
                .iter()
                .map(|b| format!("#{} ({}): {}", b.number, b.package, b.title))
                .collect();
            findings.push(PlanFinding {
                decision: Decision::Hold,
                category: FindingCategory::ReleaseCriticalBug,
                packages: pkgs,
                summary: "This update has a known serious bug and has been paused for your review."
                    .to_owned(),
                detail: items.join("; "),
            });
        }

        if !minor_bugs.is_empty() {
            let pkgs: Vec<String> = minor_bugs
                .iter()
                .map(|b| normalize_package_name(&b.package).to_owned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let items: Vec<String> = minor_bugs
                .iter()
                .map(|b| format!("#{} ({}): {}", b.number, b.package, b.title))
                .collect();
            findings.push(PlanFinding {
                decision: Decision::Warn,
                category: FindingCategory::ReleaseCriticalBug,
                packages: pkgs,
                summary: "A non-critical bug has been reported for a package in this update."
                    .to_owned(),
                detail: items.join("; "),
            });
        }
    }

    // 7. Held-back package judgements (active transitions, phasing, pins, holds).
    if !input.held.is_empty() {
        let mut waiting_pkgs = BTreeSet::new();
        let mut details = Vec::new();
        let mut has_transition = false;

        for j in input.held {
            let reason = match &j.verdict {
                Verdict::Transition {
                    transition,
                    affected,
                    ..
                } => {
                    has_transition = true;
                    format!(
                        "{}: waiting on Debian transition '{}' ({} packages affected)",
                        j.package, transition, affected
                    )
                }
                Verdict::Phased { percent } => match percent {
                    Some(pct) => format!("{}: deferred by phased rollout ({pct}%)", j.package),
                    None => format!("{}: deferred by phased rollout", j.package),
                },
                Verdict::HeldByUser => format!("{}: held by user", j.package),
                Verdict::Pinned { priority } => match priority {
                    Some(p) => format!("{}: pinned by APT (priority {p})", j.package),
                    None => format!("{}: pinned by APT", j.package),
                },
                Verdict::RcBug { bugs } => {
                    format!(
                        "{}: held back due to {} serious bug(s)",
                        j.package,
                        bugs.len()
                    )
                }
                Verdict::WouldRemove { removes } => {
                    format!(
                        "{}: installing now would remove {}",
                        j.package,
                        removes.join(", ")
                    )
                }
                Verdict::CouldNotCheck { reason } => {
                    format!("{}: kept back ({reason})", j.package)
                }
                Verdict::CanInstallNow { .. } => continue,
            };
            waiting_pkgs.insert(normalize_package_name(&j.package).to_owned());
            details.push(reason);
        }

        if !waiting_pkgs.is_empty() {
            let pkgs: Vec<String> = waiting_pkgs.into_iter().collect();
            let summary = if has_transition {
                if pkgs.len() == 1 {
                    "1 package is waiting for an ongoing Debian transition and will arrive on its own."
                        .to_owned()
                } else {
                    format!(
                        "{} packages are waiting for an ongoing Debian transition and will arrive on their own.",
                        pkgs.len()
                    )
                }
            } else if pkgs.len() == 1 {
                "1 package is held back for now and will be left untouched.".to_owned()
            } else {
                format!(
                    "{} packages are held back for now and will be left untouched.",
                    pkgs.len()
                )
            };
            findings.push(PlanFinding {
                decision: Decision::Warn,
                category: FindingCategory::ActiveTransition,
                packages: pkgs,
                summary,
                detail: details.join("; "),
            });
        }
    }

    let overall = findings
        .iter()
        .map(|f| f.decision)
        .max()
        .unwrap_or(Decision::Allow);

    let summary = build_overall_summary(sim, overall, &findings);

    PlanEvaluation {
        overall,
        findings,
        fingerprint,
        summary,
    }
}

/// Evaluates an update simulation together with optional NVIDIA transaction coherence checks.
///
/// Emits a non-overridable [`Decision::Veto`] finding with
/// [`FindingCategory::NvidiaVersionMismatch`] whenever the proposed transaction would pair NVIDIA
/// userspace version `X` with a kernel module `Y != X` or leave the running or target default
/// kernel without a matching NVIDIA module (unless a coherent driver bundle/fix is included).
pub fn evaluate_with_nvidia(
    input: &PlanInput<'_>,
    nvidia_guard: Option<&NvidiaTransactionGuard>,
) -> PlanEvaluation {
    let mut eval = evaluate(input);
    if let Some(guard) = nvidia_guard
        && let Err(issue) = nvidia::check_transaction_coherence(input.simulation, guard)
    {
        eval.findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::NvidiaVersionMismatch,
            packages: issue.packages,
            summary: issue.summary,
            detail: issue.detail,
        });
        eval.overall = eval
            .findings
            .iter()
            .map(|f| f.decision)
            .max()
            .unwrap_or(Decision::Allow);
        eval.summary = build_overall_summary(input.simulation, eval.overall, &eval.findings);
    }
    eval
}

/// Marker comment required in custom `/etc/ld.so.conf.d/*.conf` drop-ins managed by
/// `debian-update`.
pub const LD_SO_CONF_MANAGED_MARKER: &str = "# Managed by debian-update";

/// Standard Debian base `/etc/ld.so.conf.d/` filenames shipped by core Debian packages.
const STANDARD_DEBIAN_LD_SO_CONF_FILES: &[&str] = &[
    "libc.conf",
    "x86_64-linux-gnu.conf",
    "i386-linux-gnu.conf",
    "fakeroot-x86_64-linux-gnu.conf",
    "zz_i386-biarch-compat.conf",
    "zz_x32-biarch-compat.conf",
];

/// Protected audio packages that must not be removed as a side effect of enabling `:i386`
/// multilib.
const PROTECTED_AUDIO: &[&str] = &[
    "pipewire",
    "pipewire-pulse",
    "pipewire-alsa",
    "pipewire-audio",
    "pipewire-jack",
    "wireplumber",
    "libpipewire-0.3-0",
    "libpipewire-0.3-0t64",
    "pulseaudio",
    "alsa-utils",
    "libspa-0.2-modules",
];

/// Minimum NVIDIA driver major version required for `dmem` cgroup VRAM boosting.
pub const DMEM_MIN_NVIDIA_MAJOR: u32 = 615;

/// Contents of a single `/etc/ld.so.conf.d/*.conf` file supplied to
/// [`detect_franken_debian_findings`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdSoConfEntry {
    /// Logical path (e.g. `/etc/ld.so.conf.d/custom.conf`).
    pub path: String,
    /// Raw text contents of the file.
    pub contents: String,
}

/// Optional system hygiene inputs for [`detect_franken_debian_findings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrankenDebianState {
    /// Additional APT origin or repository URI strings to inspect alongside `Simulation::changes`.
    pub extra_apt_origins: Vec<String>,
    /// Candidate `/etc/ld.so.conf.d/*.conf` files present on the system.
    pub ld_so_conf_files: Vec<LdSoConfEntry>,
    /// Filesystem paths that a third-party package or bundle attempts to write.
    pub third_party_paths: Vec<String>,
    /// Optional detected host [`crate::distro::DistroKind`] for two-way origin isolation.
    /// When `None`, defaults strictly to pure [`crate::distro::DistroKind::Debian`].
    pub distro: Option<crate::distro::DistroKind>,
}

/// Optional `dmem` VRAM booster prerequisites supplied to [`detect_dmem_vram_prereq`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DmemVramContext {
    /// True when the running kernel exposes the `dmem` cgroup v2 controller.
    pub dmem_cgroup_supported: bool,
    /// Installed or target NVIDIA driver version string (e.g. `"620.60.01"` or `"580.95.05"`).
    pub nvidia_driver_version: Option<String>,
    /// `Some(true)` for the NVIDIA open kernel module, `Some(false)` for the closed-source module.
    pub nvidia_open_kernel_module: Option<bool>,
    /// Active desktop environment (e.g. `"kde"`, `"plasma"`, `"hyprland"`).
    pub active_desktop: Option<String>,
    /// Desktop environment expected by the configured VRAM booster, if explicitly known.
    pub booster_target_desktop: Option<String>,
}

/// Optional AMD graphics, Mesa, and ROCm context supplied to [`detect_amd_findings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AmdPlanContext {
    /// Running kernel release string (`uname -r`), e.g. `"6.18.2-2-cachyos"` or `"7.3.5-1-amd64"`.
    pub running_kernel: Option<String>,
    /// True when an AMD PCI display controller (`0x1002`) is present on the host.
    pub amd_gpu_present: bool,
    /// True when the host runs a graphical desktop session or has a desktop environment installed.
    pub desktop_host: bool,
    /// Currently installed packages (used for `:i386` Mesa parity and ROCm transition checks).
    pub installed: Vec<dpkg::Package>,
}

/// Combined optional guard inputs for [`evaluate_system_guard`].
#[derive(Clone, Debug, Default)]
pub struct SystemGuardContext<'a> {
    /// Optional NVIDIA userspace/kernel coherence state.
    pub nvidia_guard: Option<&'a NvidiaTransactionGuard>,
    /// Optional FrankenDebian hygiene state (origins, `ld.so.conf.d`, third-party paths).
    pub franken_debian: Option<&'a FrankenDebianState>,
    /// Optional `dmem` VRAM booster prerequisite state.
    pub dmem_vram: Option<&'a DmemVramContext>,
    /// Optional AMD graphics, Mesa multiarch, and ROCm transition state.
    pub amd: Option<&'a AmdPlanContext>,
}

/// Returns `true` when `origin` references a foreign non-Debian APT origin or PPA
/// (`ubuntu`, `mint`, `pop`, `kali`, `mx`, `ppa.launchpad`, `kisak`, `oibaf`) on pure Debian.
///
/// For distro-aware two-way isolation, see [`is_foreign_apt_origin_for_distro`].
pub(crate) fn is_foreign_apt_origin(origin: &str) -> bool {
    is_foreign_apt_origin_for_distro(origin, crate::distro::DistroKind::Debian)
}

/// Distro-aware two-way isolation check for APT origins and URIs.
///
/// * On pure [`DistroKind::Debian`], every non-Debian origin (`mx`, `mxlinux`, `mxrepo`, `mint`,
///   `linuxmint`, `ubuntu`, `pop`, `kali`, `devuan`, `zorin`, `ppa.launchpad`, `kisak`, `oibaf`)
///   remains **hard-blocked** (`true`).
/// * On official derivatives and Ubuntu/Pop!_OS, ONLY that distribution's own native origins are
///   exempted; foreign cross-distro origins (e.g., Launchpad PPA on MX/LMDE, or `mx.list` on
///   Ubuntu/Pop!_OS/Debian) remain hard-blocked (`true`).
#[must_use]
pub fn is_foreign_apt_origin_for_distro(origin: &str, distro: crate::distro::DistroKind) -> bool {
    use crate::distro::DistroKind;

    let lower = origin.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let has_token = |needle: &str| tokens.contains(&needle);

    let is_ppa = lower.contains("ppa.launchpad") || lower.contains("kisak") || lower.contains("oibaf");
    let is_ubuntu = lower.contains("ubuntu");
    let is_mx = has_token("mx") || has_token("mxlinux") || has_token("mxrepo");
    let is_mint = has_token("mint") || has_token("linuxmint");
    let is_pop = has_token("pop") || lower.contains("pop-os") || lower.contains("popos");
    let is_kali = has_token("kali");
    let is_devuan = has_token("devuan");
    let is_zorin = has_token("zorin") || lower.contains("zorinos");

    match distro {
        DistroKind::Debian => {
            is_ppa || is_ubuntu || is_mx || is_mint || is_pop || is_kali || is_devuan || is_zorin
        }
        DistroKind::MxLinux => {
            // Allow official MX Linux origins (`mx`, `mxlinux`, `mxrepo`) + Debian; block all else.
            is_ppa || is_ubuntu || is_mint || is_pop || is_kali || is_devuan || is_zorin
        }
        DistroKind::Lmde => {
            // Allow official LMDE (`mint`, `linuxmint`) + Debian; block Ubuntu/PPAs/MX/Pop/etc.
            is_ppa || is_ubuntu || is_mx || is_pop || is_kali || is_devuan || is_zorin
        }
        DistroKind::LinuxMint => {
            // Ubuntu-based Mint allows Mint + Ubuntu origins; blocks MX/Pop/Kali/Devuan/Zorin.
            is_mx || is_pop || is_kali || is_devuan || is_zorin
        }
        DistroKind::Devuan => {
            is_ppa || is_ubuntu || is_mx || is_mint || is_pop || is_kali || is_zorin
        }
        DistroKind::AntiX | DistroKind::Sparky => {
            is_ppa || is_ubuntu || is_mx || is_mint || is_pop || is_kali || is_devuan || is_zorin
        }
        DistroKind::Kali => {
            is_ppa || is_ubuntu || is_mx || is_mint || is_pop || is_devuan || is_zorin
        }
        DistroKind::Zorin => {
            is_mx || is_mint || is_pop || is_kali || is_devuan
        }
        DistroKind::PopOs => {
            // Allow Pop!_OS (`apt.pop-os.org`) + Ubuntu base; block MX/Mint/Kali/Devuan/Zorin.
            is_mx || is_mint || is_kali || is_devuan || is_zorin
        }
        k if k.is_ubuntu_official() => {
            // Allow official Ubuntu origins (and PPAs handled separately); block MX/Mint/Pop/Kali/Devuan/Zorin.
            is_mx || is_mint || is_pop || is_kali || is_devuan || is_zorin
        }
        _ => is_ppa || is_ubuntu || is_mx || is_mint || is_pop || is_kali || is_devuan || is_zorin,
    }
}

/// Returns `true` when `filename` is a standard Debian base `/etc/ld.so.conf.d/` drop-in.
pub(crate) fn is_standard_debian_ld_so_conf(filename: &str) -> bool {
    STANDARD_DEBIAN_LD_SO_CONF_FILES.contains(&filename)
}

fn is_protected_base_overwrite_path(path: &str) -> bool {
    let trimmed = path.trim();
    let normalized = trimmed.strip_prefix('/').unwrap_or(trimmed);
    normalized.starts_with("usr/lib/x86_64-linux-gnu/")
        || normalized == "usr/lib/x86_64-linux-gnu"
        || normalized.starts_with("etc/profile.d/")
        || normalized == "etc/profile.d"
}

fn is_protected_multilib_amd64_removal(base: &str) -> bool {
    is_protected_desktop(base)
        || is_protected_display_manager(base)
        || is_protected_essential(base)
        || PROTECTED_AUDIO.contains(&base)
}

fn change_base_and_arch<'a>(name: &'a str, arch: Option<&'a str>) -> (&'a str, Option<&'a str>) {
    match name.split_once(':') {
        Some((base, suffix)) => (base, Some(suffix)),
        None => (name, arch),
    }
}

fn split_lib_soname(base: &str) -> Option<(&str, &str)> {
    if !base.starts_with("lib") {
        return None;
    }
    for non_runtime in ["-dev", "-doc", "-common", "-data", "-bin", "-utils", "-dbg"] {
        if base.ends_with(non_runtime) {
            return None;
        }
    }
    let trimmed = base.strip_suffix("t64").unwrap_or(base);
    let digit_start = trimmed
        .rfind(|c: char| !c.is_ascii_digit())
        .map(|idx| idx + 1)?;
    if digit_start >= trimmed.len() {
        return None;
    }
    let stem = trimmed[..digit_start].trim_end_matches('-');
    let soname = &trimmed[digit_start..];
    if stem.len() <= 3 || soname.is_empty() {
        return None;
    }
    Some((stem, soname))
}

fn is_vram_booster_pkg(name: &str) -> bool {
    let base = normalize_package_name(name).to_ascii_lowercase();
    base == "dmemcg-booster"
        || base == "vram-booster"
        || base == "foreground-vram-booster"
        || base.contains("dmemcg")
        || (base.contains("vram") && base.contains("booster"))
}

fn parse_major_version(ver: &str) -> Option<u32> {
    let trimmed = ver.trim();
    let without_epoch = trimmed.split_once(':').map_or(trimmed, |(_, rest)| rest);
    let first = without_epoch.split('.').next()?;
    let digits: String = first.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn parse_major_minor(ver: &str) -> Option<(u64, u64)> {
    let trimmed = ver.trim();
    let without_epoch = trimmed.split_once(':').map_or(trimmed, |(_, rest)| rest);
    let upstream = without_epoch
        .split_once('-')
        .map_or(without_epoch, |(u, _)| u);
    let mut parts = upstream.split('.');
    let major_str = parts.next()?;
    let minor_str = parts.next()?;
    let major_digits: String = major_str.chars().take_while(char::is_ascii_digit).collect();
    let minor_digits: String = minor_str.chars().take_while(char::is_ascii_digit).collect();
    if major_digits.is_empty() || minor_digits.is_empty() {
        return None;
    }
    let major = major_digits.parse::<u64>().ok()?;
    let minor = minor_digits.parse::<u64>().ok()?;
    Some((major, minor))
}

fn normalize_desktop_family(desktop: &str) -> Option<&'static str> {
    let lower = desktop.to_ascii_lowercase();
    if lower.contains("hyprland") {
        Some("hyprland")
    } else if lower.contains("kde") || lower.contains("plasma") {
        Some("kde")
    } else {
        None
    }
}

/// Detects FrankenDebian risks in the simulated plan and optional system hygiene state.
///
/// Emits non-overridable [`Decision::Veto`] findings with [`FindingCategory::FrankenDebianRisk`]
/// when:
/// * any planned package or extra APT origin references a foreign non-Debian origin (`ubuntu`,
///   `mint`, `pop`, `kali`, `mx`, `ppa.launchpad`, `kisak`, `oibaf`),
/// * an unauthorized `/etc/ld.so.conf.d/*.conf` file lacks `# Managed by debian-update`, or
/// * a third-party payload attempts to overwrite Debian base paths (`/usr/lib/x86_64-linux-gnu/`
///   or `/etc/profile.d/`).
pub fn detect_franken_debian_findings(
    sim: &Simulation,
    state: Option<&FrankenDebianState>,
) -> Vec<PlanFinding> {
    let mut findings = Vec::new();

    // 1. Foreign APT origins in simulation changes or extra origins (two-way distro-isolated).
    let host_distro = state
        .and_then(|st| st.distro)
        .unwrap_or(crate::distro::DistroKind::Debian);
    let mut foreign_pkgs = BTreeSet::new();
    let mut foreign_origins = BTreeSet::new();
    for change in &sim.changes {
        for origin in &change.origins {
            if is_foreign_apt_origin_for_distro(origin, host_distro) {
                foreign_pkgs.insert(change.name.clone());
                foreign_origins.insert(origin.clone());
            }
        }
    }
    if let Some(st) = state {
        for origin in &st.extra_apt_origins {
            if is_foreign_apt_origin_for_distro(origin, host_distro) {
                foreign_origins.insert(origin.clone());
            }
        }
    }
    if !foreign_origins.is_empty() {
        let pkgs: Vec<String> = foreign_pkgs.into_iter().collect();
        let origins: Vec<String> = foreign_origins.into_iter().collect();
        findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::FrankenDebianRisk,
            packages: pkgs,
            summary: "This update pulls packages from a non-Debian repository, which risks breaking Debian."
                .to_owned(),
            detail: format!(
                "Foreign non-Debian APT origin(s) detected: {}",
                origins.join(", ")
            ),
        });
    }

    if let Some(st) = state {
        // 2. Unauthorized /etc/ld.so.conf.d/*.conf files without `# Managed by debian-update`.
        let mut unauthorized_ld = Vec::new();
        for entry in &st.ld_so_conf_files {
            if !entry.path.ends_with(".conf") {
                continue;
            }
            let filename = entry.path.rsplit('/').next().unwrap_or(entry.path.as_str());
            if is_standard_debian_ld_so_conf(filename) {
                continue;
            }
            let has_marker = entry
                .contents
                .lines()
                .any(|line| line.trim() == LD_SO_CONF_MANAGED_MARKER);
            if !has_marker {
                unauthorized_ld.push(entry.path.clone());
            }
        }
        if !unauthorized_ld.is_empty() {
            unauthorized_ld.sort();
            unauthorized_ld.dedup();
            findings.push(PlanFinding {
                decision: Decision::Veto,
                category: FindingCategory::FrankenDebianRisk,
                packages: Vec::new(),
                summary:
                    "An unmanaged dynamic linker override was found in /etc/ld.so.conf.d, so the update has been blocked."
                        .to_owned(),
                detail: format!(
                    "Unauthorized /etc/ld.so.conf.d/*.conf file(s) missing '{LD_SO_CONF_MANAGED_MARKER}': {}",
                    unauthorized_ld.join(", ")
                ),
            });
        }

        // 3. Third-party files attempting to overwrite Debian base system paths.
        let mut base_overwrites: Vec<String> = st
            .third_party_paths
            .iter()
            .filter(|p| is_protected_base_overwrite_path(p))
            .cloned()
            .collect();
        if !base_overwrites.is_empty() {
            base_overwrites.sort();
            base_overwrites.dedup();
            findings.push(PlanFinding {
                decision: Decision::Veto,
                category: FindingCategory::FrankenDebianRisk,
                packages: Vec::new(),
                summary:
                    "A third-party payload attempts to overwrite Debian base system paths, so the update has been blocked."
                        .to_owned(),
                detail: format!(
                    "Protected Debian base path overwrite(s) blocked: {}",
                    base_overwrites.join(", ")
                ),
            });
        }
    }

    findings
}

/// Detects 32-bit (`i386`) vs 64-bit (`amd64`) multilib skew or protected `:amd64` removals
/// triggered by `:i386` package changes.
///
/// Emits [`FindingCategory::MultilibSkew`] findings:
/// * [`Decision::Veto`] when installing/upgrading `:i386` packages proposes removing protected
///   `:amd64` desktop, display-manager, essential, or audio packages, or when `:amd64` and `:i386`
///   siblings of the same package in the same transaction have diverging versions.
/// * [`Decision::Warn`] when a single-architecture upgrade diverges from an installed opposite-arch
///   sibling or when `:amd64` and `:i386` shared-library siblings diverge in soname within the
///   transaction.
pub fn detect_multilib_skew(sim: &Simulation, installed: &[dpkg::Package]) -> Vec<PlanFinding> {
    let mut findings = Vec::new();

    let has_i386_change = sim.changes.iter().any(|c| {
        let (_, arch) = change_base_and_arch(&c.name, c.arch.as_deref());
        arch == Some("i386")
    });

    // 1. Enabling/installing :i386 while removing protected :amd64 desktop/audio packages -> Veto.
    if has_i386_change {
        let mut protected_removals = BTreeSet::new();
        for rem in &sim.removals {
            let (base, arch) = change_base_and_arch(&rem.name, None);
            if arch != Some("i386") && is_protected_multilib_amd64_removal(base) {
                protected_removals.insert(rem.name.clone());
            }
        }
        if !protected_removals.is_empty() {
            let pkgs: Vec<String> = protected_removals.into_iter().collect();
            findings.push(PlanFinding {
                decision: Decision::Veto,
                category: FindingCategory::MultilibSkew,
                detail: format!(
                    "Enabling or updating i386 packages would remove protected amd64 desktop/audio package(s): {}",
                    pkgs.join(", ")
                ),
                summary:
                    "Enabling 32-bit packages would remove protected 64-bit desktop or audio packages, so it has been blocked."
                        .to_owned(),
                packages: pkgs,
            });
        }
    }

    // 2. Track planned amd64 and i386 versions by base package name.
    let mut planned_amd64: BTreeMap<&str, &str> = BTreeMap::new();
    let mut planned_i386: BTreeMap<&str, &str> = BTreeMap::new();
    for change in &sim.changes {
        let (base, arch) = change_base_and_arch(&change.name, change.arch.as_deref());
        match arch {
            Some("amd64") => {
                planned_amd64.insert(base, change.new.as_str());
            }
            Some("i386") => {
                planned_i386.insert(base, change.new.as_str());
            }
            _ => {}
        }
    }

    // Direct version skew between :amd64 and :i386 siblings in the same transaction -> Veto.
    let mut direct_skew_pkgs = BTreeSet::new();
    let mut direct_skew_details = Vec::new();
    for (base, amd64_ver) in &planned_amd64 {
        if let Some(i386_ver) = planned_i386.get(base)
            && amd64_ver != i386_ver
        {
            direct_skew_pkgs.insert((*base).to_owned());
            direct_skew_details.push(format!("{base} (amd64={amd64_ver}, i386={i386_ver})"));
        }
    }
    if !direct_skew_pkgs.is_empty() {
        let pkgs: Vec<String> = direct_skew_pkgs.into_iter().collect();
        findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::MultilibSkew,
            packages: pkgs,
            summary:
                "64-bit and 32-bit versions of the same library diverge in this update, so it has been blocked."
                    .to_owned(),
            detail: format!(
                "Transaction amd64/i386 version skew: {}",
                direct_skew_details.join(", ")
            ),
        });
    }

    // Partial multilib upgrade skew against installed opposite-arch siblings -> Warn.
    let removed_pairs: BTreeSet<(&str, Option<&str>)> = sim
        .removals
        .iter()
        .map(|r| change_base_and_arch(&r.name, None))
        .collect();
    let mut installed_amd64: BTreeMap<&str, &str> = BTreeMap::new();
    let mut installed_i386: BTreeMap<&str, &str> = BTreeMap::new();
    for pkg in installed.iter().filter(|p| p.is_installed()) {
        let base = normalize_package_name(&pkg.name);
        match pkg.arch.as_str() {
            "amd64" => {
                installed_amd64.insert(base, pkg.version.as_str());
            }
            "i386" => {
                installed_i386.insert(base, pkg.version.as_str());
            }
            _ => {}
        }
    }

    let mut warn_pkgs = BTreeSet::new();
    let mut warn_details = Vec::new();

    for (base, amd64_ver) in &planned_amd64 {
        if planned_i386.contains_key(base) || removed_pairs.contains(&(base, Some("i386"))) {
            continue;
        }
        if let Some(inst_i386) = installed_i386.get(base)
            && inst_i386 != amd64_ver
        {
            warn_pkgs.insert((*base).to_owned());
            warn_details.push(format!(
                "{base} (planned amd64={amd64_ver}, installed i386={inst_i386})"
            ));
        }
    }
    for (base, i386_ver) in &planned_i386 {
        if planned_amd64.contains_key(base)
            || removed_pairs.contains(&(base, Some("amd64")))
            || removed_pairs.contains(&(base, None))
        {
            continue;
        }
        if let Some(inst_amd64) = installed_amd64.get(base)
            && inst_amd64 != i386_ver
        {
            warn_pkgs.insert((*base).to_owned());
            warn_details.push(format!(
                "{base} (installed amd64={inst_amd64}, planned i386={i386_ver})"
            ));
        }
    }

    // 3. Soname divergence between :amd64 and :i386 shared libs in the same transaction -> Warn.
    let mut amd64_sonames: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut i386_sonames: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for base in planned_amd64.keys() {
        if let Some((stem, soname)) = split_lib_soname(base) {
            amd64_sonames.entry(stem).or_default().insert(soname);
        }
    }
    for base in planned_i386.keys() {
        if let Some((stem, soname)) = split_lib_soname(base) {
            i386_sonames.entry(stem).or_default().insert(soname);
        }
    }
    for (stem, a_set) in &amd64_sonames {
        if let Some(i_set) = i386_sonames.get(stem)
            && a_set != i_set
        {
            warn_pkgs.insert((*stem).to_owned());
            let a_list: Vec<&str> = a_set.iter().copied().collect();
            let i_list: Vec<&str> = i_set.iter().copied().collect();
            warn_details.push(format!(
                "{stem} soname divergence (amd64={}, i386={})",
                a_list.join("/"),
                i_list.join("/")
            ));
        }
    }

    if !warn_pkgs.is_empty() {
        let pkgs: Vec<String> = warn_pkgs.into_iter().collect();
        findings.push(PlanFinding {
            decision: Decision::Warn,
            category: FindingCategory::MultilibSkew,
            packages: pkgs,
            summary:
                "Some 64-bit and 32-bit shared libraries are out of sync in version or soname."
                    .to_owned(),
            detail: format!("Multilib skew detected: {}", warn_details.join("; ")),
        });
    }

    findings
}

/// Detects unmet kernel, driver, or desktop prerequisites when `dmemcg-booster` or a foreground
/// VRAM booster is planned or installed.
///
/// Emits [`Decision::Warn`] with [`FindingCategory::DmemVramPrereq`] when any of the following
/// holds:
/// * the `dmem` cgroup v2 controller is unavailable,
/// * the NVIDIA driver uses the closed-source kernel module or is older than `615`, or
/// * the active desktop (KDE vs Hyprland) does not match the booster's target desktop.
pub fn detect_dmem_vram_prereq(
    sim: &Simulation,
    installed: &[dpkg::Package],
    ctx: &DmemVramContext,
) -> Vec<PlanFinding> {
    let removed: BTreeSet<&str> = sim
        .removals
        .iter()
        .map(|r| normalize_package_name(&r.name))
        .collect();

    let mut booster_pkgs = BTreeSet::new();
    for change in &sim.changes {
        if is_vram_booster_pkg(&change.name) {
            booster_pkgs.insert(normalize_package_name(&change.name).to_owned());
        }
    }
    for pkg in installed.iter().filter(|p| p.is_installed()) {
        let base = normalize_package_name(&pkg.name);
        if is_vram_booster_pkg(base) && !removed.contains(base) {
            booster_pkgs.insert(base.to_owned());
        }
    }

    if booster_pkgs.is_empty() {
        return Vec::new();
    }

    let mut issues = Vec::new();

    if !ctx.dmem_cgroup_supported {
        issues.push("kernel cgroup v2 'dmem' controller is not available".to_owned());
    }

    if ctx.nvidia_open_kernel_module == Some(false) {
        issues.push(
            "closed-source NVIDIA kernel module is active (dmem VRAM boosting requires the open kernel module)"
                .to_owned(),
        );
    }

    if let Some(ver) = &ctx.nvidia_driver_version
        && let Some(major) = parse_major_version(ver)
        && major < DMEM_MIN_NVIDIA_MAJOR
    {
        issues.push(format!(
            "NVIDIA driver {ver} is older than the required {DMEM_MIN_NVIDIA_MAJOR}+ series"
        ));
    }

    let inferred_target = ctx
        .booster_target_desktop
        .as_deref()
        .and_then(normalize_desktop_family)
        .or_else(|| {
            booster_pkgs
                .iter()
                .find_map(|p| normalize_desktop_family(p))
        });
    if let (Some(active), Some(target)) = (
        ctx.active_desktop
            .as_deref()
            .and_then(normalize_desktop_family),
        inferred_target,
    ) && active != target
    {
        issues.push(format!(
            "desktop mismatch: active desktop is {active}, but VRAM booster targets {target}"
        ));
    }

    if issues.is_empty() {
        return Vec::new();
    }

    let pkgs: Vec<String> = booster_pkgs.into_iter().collect();
    vec![PlanFinding {
        decision: Decision::Warn,
        category: FindingCategory::DmemVramPrereq,
        packages: pkgs,
        summary: "A foreground VRAM booster is configured, but system prerequisites are not met."
            .to_owned(),
        detail: issues.join("; "),
    }]
}

/// Detects when an APT upgrade shifts `hyprland` across a minor or major version while a local
/// chroot-built `noctalia` package is installed.
///
/// Emits [`Decision::Warn`] with [`FindingCategory::NoctaliaHyprlandSkew`] advising the user to
/// rebuild the matching Noctalia tag.
pub fn detect_noctalia_hyprland_skew(
    sim: &Simulation,
    installed: &[dpkg::Package],
) -> Vec<PlanFinding> {
    let removed: BTreeSet<&str> = sim
        .removals
        .iter()
        .map(|r| normalize_package_name(&r.name))
        .collect();
    let upgraded: BTreeSet<&str> = sim
        .changes
        .iter()
        .map(|c| normalize_package_name(&c.name))
        .collect();

    let noctalia_installed: Vec<&dpkg::Package> = installed
        .iter()
        .filter(|p| {
            let base = normalize_package_name(&p.name);
            p.is_installed()
                && (base == "noctalia" || base.starts_with("noctalia-"))
                && !removed.contains(base)
                && !upgraded.contains(base)
        })
        .collect();

    if noctalia_installed.is_empty() {
        return Vec::new();
    }

    let Some(hypr_change) = sim
        .changes
        .iter()
        .find(|c| normalize_package_name(&c.name) == "hyprland")
    else {
        return Vec::new();
    };

    let old_ver = hypr_change.old.as_deref().or_else(|| {
        installed
            .iter()
            .find(|p| p.is_installed() && normalize_package_name(&p.name) == "hyprland")
            .map(|p| p.version.as_str())
    });

    let (Some(old_ver_str), Some(new_mm)) = (old_ver, parse_major_minor(&hypr_change.new)) else {
        return Vec::new();
    };
    let Some(old_mm) = parse_major_minor(old_ver_str) else {
        return Vec::new();
    };

    if old_mm == new_mm {
        return Vec::new();
    }

    let mut pkgs = BTreeSet::new();
    pkgs.insert("hyprland".to_owned());
    let mut noctalia_desc = Vec::new();
    for pkg in &noctalia_installed {
        pkgs.insert(normalize_package_name(&pkg.name).to_owned());
        noctalia_desc.push(format!("{} ({})", pkg.name, pkg.version));
    }

    vec![PlanFinding {
        decision: Decision::Warn,
        category: FindingCategory::NoctaliaHyprlandSkew,
        packages: pkgs.into_iter().collect(),
        summary:
            "Hyprland is changing across a minor or major version; rebuild your local Noctalia package to match."
                .to_owned(),
        detail: format!(
            "hyprland shifts from {old_ver_str} to {} while local Noctalia package(s) are installed: {}. Rebuild the matching Noctalia tag after upgrading.",
            hypr_change.new,
            noctalia_desc.join(", ")
        ),
    }]
}

fn is_cachyos_or_modern_amd_kernel(release: &str) -> bool {
    if amd::is_cachyos_kernel(release) {
        return true;
    }
    parse_major_minor(release).is_some_and(|(major, minor)| (major, minor) >= (6, 14))
}

fn is_non_debian_origin(origins: &[String]) -> bool {
    origins.is_empty()
        || origins
            .iter()
            .any(|o| !o.to_ascii_lowercase().contains("debian"))
}

/// Detects AMD DKMS/foreign-Mesa conflicts, `:amd64`/`:i386` Mesa multiarch skew or accidental
/// Mesa/`libgbm1` removals, and Debian ROCm transition breakages in `sim`.
///
/// Emits:
/// * [`FindingCategory::AmdGpuDkmsConflict`] ([`Decision::Veto`], non-overridable) when
///   `amdgpu-dkms`/`amdgpu-core` is planned alongside a CachyOS or `>= 6.14` Debian kernel, or
///   when `mesa-amdgpu-*` is pulled from a non-Debian origin.
/// * [`FindingCategory::MesaMultiarchSkew`] ([`Decision::Hold`] or [`Decision::Veto`]) when core
///   Mesa `:amd64` and `:i386` versions desynchronize or core Mesa/`libgbm1` would be removed.
/// * [`FindingCategory::RocmTransitionBreakage`] ([`Decision::Hold`]) on obsolete `libamdhip64-5`
///   dependency breakage, ROCm transition package removal, or unexpected `rocm-opencl-icd` <->
///   `mesa-opencl-icd` conflict.
pub fn detect_amd_findings(sim: &Simulation, ctx: &AmdPlanContext) -> Vec<PlanFinding> {
    let mut findings = Vec::new();

    // 1. AmdGpuDkmsConflict -> non-overridable Veto.
    let kernel_incompatible = ctx
        .running_kernel
        .as_deref()
        .is_some_and(is_cachyos_or_modern_amd_kernel)
        || sim.changes.iter().any(|c| {
            let base = normalize_package_name(&c.name);
            base.starts_with("linux-image-")
                && (is_cachyos_or_modern_amd_kernel(base.trim_start_matches("linux-image-"))
                    || is_cachyos_or_modern_amd_kernel(&c.new))
        });

    let mut dkms_pkgs = BTreeSet::new();
    let mut foreign_mesa_amdgpu = BTreeSet::new();
    for change in &sim.changes {
        let base = normalize_package_name(&change.name);
        if matches!(base, "amdgpu-dkms" | "amdgpu-core") && kernel_incompatible {
            dkms_pkgs.insert(change.name.clone());
        } else if base.starts_with("mesa-amdgpu-") && is_non_debian_origin(&change.origins) {
            foreign_mesa_amdgpu.insert(change.name.clone());
        }
    }

    if !dkms_pkgs.is_empty() || !foreign_mesa_amdgpu.is_empty() {
        let mut pkgs: BTreeSet<String> = dkms_pkgs.iter().cloned().collect();
        pkgs.extend(foreign_mesa_amdgpu.iter().cloned());
        let mut detail_parts = Vec::new();
        if !dkms_pkgs.is_empty() {
            let krel = ctx
                .running_kernel
                .as_deref()
                .unwrap_or("modern >= 6.14/CachyOS");
            let list: Vec<&str> = dkms_pkgs.iter().map(String::as_str).collect();
            detail_parts.push(format!(
                "Out-of-tree AMD DKMS package(s) ({}) conflict with in-tree amdgpu on kernel {krel}",
                list.join(", ")
            ));
        }
        if !foreign_mesa_amdgpu.is_empty() {
            let list: Vec<&str> = foreign_mesa_amdgpu.iter().map(String::as_str).collect();
            detail_parts.push(format!(
                "Non-Debian mesa-amdgpu package(s) would collide with Debian Mesa: {}",
                list.join(", ")
            ));
        }
        findings.push(PlanFinding {
            decision: Decision::Veto,
            category: FindingCategory::AmdGpuDkmsConflict,
            packages: pkgs.into_iter().collect(),
            summary:
                "Installing amdgpu-dkms would break the built-in AMD driver on this kernel, so the change was blocked."
                    .to_owned(),
            detail: detail_parts.join("; "),
        });
    }

    // 2. MesaMultiarchSkew -> Hold or Veto.
    let mut mesa_removed_amd64 = BTreeSet::new();
    let mut mesa_removed_i386 = BTreeSet::new();
    let mut removes_critical_desktop_mesa = false;
    for rem in &sim.removals {
        let (base, arch) = change_base_and_arch(&rem.name, None);
        if !amd::CORE_MESA_PACKAGES.contains(&base) {
            continue;
        }
        if arch == Some("i386") {
            mesa_removed_i386.insert(base.to_owned());
        } else {
            if matches!(base, "libgbm1" | "mesa-libgallium" | "mesa-vulkan-drivers") {
                mesa_removed_amd64.insert(rem.name.clone());
                if matches!(base, "libgbm1" | "mesa-libgallium") && ctx.desktop_host {
                    removes_critical_desktop_mesa = true;
                }
            }
        }
    }

    let mut planned_mesa_amd64: BTreeMap<&str, &str> = BTreeMap::new();
    let mut planned_mesa_i386: BTreeMap<&str, &str> = BTreeMap::new();
    for change in &sim.changes {
        let (base, arch) = change_base_and_arch(&change.name, change.arch.as_deref());
        if !amd::CORE_MESA_PACKAGES.contains(&base) {
            continue;
        }
        match arch {
            Some("i386") => {
                planned_mesa_i386.insert(base, change.new.as_str());
            }
            Some("amd64") | None => {
                planned_mesa_amd64.insert(base, change.new.as_str());
            }
            _ => {}
        }
    }

    let mut installed_mesa_amd64: BTreeMap<&str, &str> = BTreeMap::new();
    let mut installed_mesa_i386: BTreeMap<&str, &str> = BTreeMap::new();
    for pkg in ctx.installed.iter().filter(|p| p.is_installed()) {
        let base = normalize_package_name(&pkg.name);
        if !amd::CORE_MESA_PACKAGES.contains(&base) {
            continue;
        }
        match pkg.arch.as_str() {
            "amd64" => {
                installed_mesa_amd64.insert(base, pkg.version.as_str());
            }
            "i386" => {
                installed_mesa_i386.insert(base, pkg.version.as_str());
            }
            _ => {}
        }
    }

    let mut mesa_issue_pkgs = BTreeSet::new();
    let mut mesa_details = Vec::new();

    if !mesa_removed_amd64.is_empty() && (ctx.desktop_host || ctx.amd_gpu_present) {
        let list: Vec<&str> = mesa_removed_amd64.iter().map(String::as_str).collect();
        mesa_details.push(format!(
            "Core Mesa/graphics package(s) scheduled for removal: {}",
            list.join(", ")
        ));
        mesa_issue_pkgs.extend(mesa_removed_amd64);
    }

    for (base, amd64_ver) in &planned_mesa_amd64 {
        if let Some(i386_ver) = planned_mesa_i386.get(base) {
            if amd64_ver != i386_ver {
                mesa_issue_pkgs.insert((*base).to_owned());
                mesa_details.push(format!(
                    "{base} version skew in transaction (amd64={amd64_ver}, i386={i386_ver})"
                ));
            }
        } else if mesa_removed_i386.contains(*base) {
            mesa_issue_pkgs.insert(format!("{base}:i386"));
            mesa_details.push(format!(
                "{base}:amd64 upgraded to {amd64_ver} while removing {base}:i386"
            ));
        } else if let Some(inst_i386) = installed_mesa_i386.get(base)
            && inst_i386 != amd64_ver
        {
            mesa_issue_pkgs.insert((*base).to_owned());
            mesa_details.push(format!(
                "{base} desync (planned amd64={amd64_ver}, installed i386={inst_i386})"
            ));
        }
    }

    for (base, i386_ver) in &planned_mesa_i386 {
        if planned_mesa_amd64.contains_key(base) {
            continue;
        }
        if let Some(inst_amd64) = installed_mesa_amd64.get(base)
            && inst_amd64 != i386_ver
        {
            mesa_issue_pkgs.insert((*base).to_owned());
            mesa_details.push(format!(
                "{base} desync (installed amd64={inst_amd64}, planned i386={i386_ver})"
            ));
        }
    }

    if !mesa_details.is_empty() {
        let decision = if removes_critical_desktop_mesa {
            Decision::Veto
        } else {
            Decision::Hold
        };
        findings.push(PlanFinding {
            decision,
            category: FindingCategory::MesaMultiarchSkew,
            packages: mesa_issue_pkgs.into_iter().collect(),
            summary:
                "This update would break 32-bit and 64-bit Mesa alignment needed by Steam and your desktop."
                    .to_owned(),
            detail: mesa_details.join("; "),
        });
    }

    // 3. RocmTransitionBreakage -> Hold.
    let mut rocm_pkgs = BTreeSet::new();
    let mut rocm_details = Vec::new();

    let planned_hip5 = sim
        .changes
        .iter()
        .any(|c| normalize_package_name(&c.name) == "libamdhip64-5");
    let installed_hip5 = ctx
        .installed
        .iter()
        .any(|p| p.is_installed() && normalize_package_name(&p.name) == "libamdhip64-5");
    let removing_hip5 = sim
        .removals
        .iter()
        .any(|r| normalize_package_name(&r.name) == "libamdhip64-5");
    let planned_hsa_ge_64 = sim.changes.iter().any(|c| {
        normalize_package_name(&c.name) == "libhsa-runtime64-1"
            && debver::compare(&c.new, "6.4").is_some_and(|ord| ord != std::cmp::Ordering::Less)
    });
    let installed_hsa_ge_64 = ctx.installed.iter().any(|p| {
        p.is_installed()
            && normalize_package_name(&p.name) == "libhsa-runtime64-1"
            && debver::compare(&p.version, "6.4").is_some_and(|ord| ord != std::cmp::Ordering::Less)
    });
    let has_comgr2 = ctx
        .installed
        .iter()
        .any(|p| p.is_installed() && normalize_package_name(&p.name) == "libamd-comgr2")
        || sim
            .changes
            .iter()
            .any(|c| normalize_package_name(&c.name) == "libamd-comgr2");

    if planned_hip5 && (planned_hsa_ge_64 || installed_hsa_ge_64 || !has_comgr2) {
        rocm_pkgs.insert("libamdhip64-5".to_owned());
        rocm_details.push(
            "Planned libamdhip64-5 has broken dependencies (requires removed libamd-comgr2 and conflicts with libhsa-runtime64-1 >= 6.4)".to_owned(),
        );
    } else if installed_hip5 && !removing_hip5 && planned_hsa_ge_64 {
        rocm_pkgs.insert("libamdhip64-5".to_owned());
        rocm_pkgs.insert("libhsa-runtime64-1".to_owned());
        rocm_details.push(
            "Upgrading libhsa-runtime64-1 (>= 6.4) breaks installed legacy libamdhip64-5"
                .to_owned(),
        );
    }

    let removed_rocm: Vec<String> = sim
        .removals
        .iter()
        .map(|r| normalize_package_name(&r.name))
        .filter(|base| amd::is_rocm_package_name(base))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !removed_rocm.is_empty() {
        for pkg in &removed_rocm {
            rocm_pkgs.insert(pkg.clone());
        }
        rocm_details.push(format!(
            "ROCm package(s) scheduled for removal during transition: {}",
            removed_rocm.join(", ")
        ));
    }

    let planned_rocm_ocl = sim
        .changes
        .iter()
        .any(|c| normalize_package_name(&c.name) == "rocm-opencl-icd");
    let planned_mesa_ocl = sim
        .changes
        .iter()
        .any(|c| normalize_package_name(&c.name) == "mesa-opencl-icd");
    let installed_rocm_ocl = ctx
        .installed
        .iter()
        .any(|p| p.is_installed() && normalize_package_name(&p.name) == "rocm-opencl-icd");
    let installed_mesa_ocl = ctx
        .installed
        .iter()
        .any(|p| p.is_installed() && normalize_package_name(&p.name) == "mesa-opencl-icd");
    let removed_mesa_ocl = sim
        .removals
        .iter()
        .any(|r| normalize_package_name(&r.name) == "mesa-opencl-icd");
    let removed_rocm_ocl = sim
        .removals
        .iter()
        .any(|r| normalize_package_name(&r.name) == "rocm-opencl-icd");

    if (planned_rocm_ocl && (planned_mesa_ocl || installed_mesa_ocl || removed_mesa_ocl))
        || (planned_mesa_ocl && (installed_rocm_ocl || removed_rocm_ocl))
    {
        rocm_pkgs.insert("rocm-opencl-icd".to_owned());
        rocm_pkgs.insert("mesa-opencl-icd".to_owned());
        rocm_details.push(
            "Transaction triggers the dpkg Conflicts between rocm-opencl-icd and mesa-opencl-icd"
                .to_owned(),
        );
    }

    if !rocm_details.is_empty() {
        findings.push(PlanFinding {
            decision: Decision::Hold,
            category: FindingCategory::RocmTransitionBreakage,
            packages: rocm_pkgs.into_iter().collect(),
            summary:
                "AMD ROCm packages are in the middle of a Debian library transition; waiting avoids removing working compute tools."
                    .to_owned(),
            detail: rocm_details.join("; "),
        });
    }

    findings
}

/// Evaluates an update plan with all optional system guard checks (NVIDIA coherence, FrankenDebian
/// hygiene, 32-bit multilib skew, `dmem` VRAM prerequisites, Hyprland-Noctalia version drift, and
/// AMD DKMS/Mesa/ROCm guards).
pub fn evaluate_system_guard(
    input: &PlanInput<'_>,
    ctx: &SystemGuardContext<'_>,
) -> PlanEvaluation {
    let mut eval = evaluate_with_nvidia(input, ctx.nvidia_guard);

    eval.findings.extend(detect_franken_debian_findings(
        input.simulation,
        ctx.franken_debian,
    ));
    eval.findings
        .extend(detect_multilib_skew(input.simulation, input.installed));
    if let Some(dmem) = ctx.dmem_vram {
        eval.findings.extend(detect_dmem_vram_prereq(
            input.simulation,
            input.installed,
            dmem,
        ));
    }
    eval.findings.extend(detect_noctalia_hyprland_skew(
        input.simulation,
        input.installed,
    ));
    if let Some(amd_ctx) = ctx.amd {
        eval.findings
            .extend(detect_amd_findings(input.simulation, amd_ctx));
    }

    eval.overall = eval
        .findings
        .iter()
        .map(|f| f.decision)
        .max()
        .unwrap_or(Decision::Allow);
    eval.summary = build_overall_summary(input.simulation, eval.overall, &eval.findings);
    eval
}

fn build_overall_summary(sim: &Simulation, overall: Decision, findings: &[PlanFinding]) -> String {
    match overall {
        Decision::Allow => {
            let n = sim.changes.len();
            match n {
                0 => "Your system is already up to date. Nothing will be changed.".to_owned(),
                1 => "1 update is ready. Nothing will be removed.".to_owned(),
                _ => format!("{n} updates are ready. Nothing will be removed."),
            }
        }
        Decision::Warn => {
            let n = sim.changes.len();
            match n {
                0 => findings
                    .iter()
                    .find(|f| f.decision == Decision::Warn)
                    .map(|f| f.summary.clone())
                    .unwrap_or_else(|| "No updates are ready right now.".to_owned()),
                1 => "1 update is ready with a notice to review.".to_owned(),
                _ => format!("{n} updates are ready with notices to review."),
            }
        }
        Decision::Hold => findings
            .iter()
            .find(|f| f.decision == Decision::Hold)
            .map(|f| f.summary.clone())
            .unwrap_or_else(|| "This update needs your confirmation before continuing.".to_owned()),
        Decision::Veto => findings
            .iter()
            .find(|f| f.decision == Decision::Veto)
            .map(|f| f.summary.clone())
            .unwrap_or_else(|| "This update has been blocked to protect your system.".to_owned()),
    }
}

/// Minimal pure-Rust FIPS 180-4 SHA-256 implementation (no external dependencies).
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn new() -> Self {
        Self {
            state: Self::H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (slot, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &wi) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        let deltas = [a, b, c, d, e, f, g, h];
        for (slot, delta) in self.state.iter_mut().zip(deltas) {
            *slot = slot.wrapping_add(delta);
        }
    }

    fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            for byte in word.to_be_bytes() {
                let hi = (byte >> 4) as usize;
                let lo = (byte & 0x0f) as usize;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push(HEX[hi] as char);
                out.push(HEX[lo] as char);
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Dynamic RustGuard Safe Full-Upgrade (fail-closed Sid/testing transition guard)
// ---------------------------------------------------------------------------

/// Maximum number of auto-installed obsolete transition support packages that RustGuard may
/// allow `full-upgrade` to replace automatically.
pub const SAFE_FULL_UPGRADE_MAX_REMOVALS: usize = 12;

/// Returns `true` ONLY for pure auto-installed library or runtime transition support packages
/// (never user apps, desktop components, kernels, bootloaders, shells, or core graphics/libc).
pub fn is_safe_transition_support_package(name: &str) -> bool {
    let base = normalize_package_name(name);
    if base.is_empty()
        || is_protected_desktop(base)
        || is_protected_display_manager(base)
        || is_protected_essential(base)
        || matches!(
            base,
            "libc6"
                | "libgbm1"
                | "libgl1"
                | "libegl1"
                | "libvulkan1"
                | "libx11-6"
                | "python3"
                | "python3-minimal"
                | "python3-apt"
                | "python3-dbus"
                | "noctalia"
                | "noctalia-shell"
                | "kitty"
                | "konsole"
                | "alacritty"
                | "foot"
                | "bash"
                | "zsh"
                | "fish"
        )
        || base.starts_with("linux-")
        || base.starts_with("nvidia-")
        || base.starts_with("cachyos-")
        || base.starts_with("libnvidia-")
        || base.starts_with("libcuda")
        || base.starts_with("mesa-")
        || base.starts_with("xserver-")
        || base.starts_with("plasma-")
        || base.starts_with("kde-")
        || base.starts_with("gnome-")
        || base.starts_with("hyprland")
        || base.starts_with("systemd")
        || base.starts_with("libsystemd")
        || base.starts_with("libpam")
        || base.starts_with("grub-")
        || base.starts_with("shim-")
        || base.starts_with("dbus")
    {
        return false;
    }

    base.starts_with("lib")
        || base.starts_with("perl-modules-")
        || base.starts_with("python3-")
        || base.starts_with("qml6-module-")
        || base.starts_with("qml-module-")
        || base.ends_with("-data")
        || base.ends_with("-common")
        || base.ends_with("-support")
        || base.ends_with("-l10n")
        || base.ends_with("-plugins")
}

/// RustGuard's decision on whether `apt-get full-upgrade` is strictly safe to unlock kept-back
/// packages during a Debian testing/sid transition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SafeFullUpgradeVerdict {
    /// `upgrade --with-new-pkgs` already has nothing held back, or `full-upgrade` does not unlock
    /// any additional updates.
    #[default]
    NotNeeded,
    /// Every removed package is an auto-installed obsolete library/support package, zero protected
    /// or manually installed packages are affected, and zero RustGuard vetoes fired.
    Safe {
        /// Additional package installs/upgrades unlocked over `upgrade --with-new-pkgs`.
        unlocked_upgrades: usize,
        /// Obsolete auto-installed support packages replaced by the transition.
        replaced_support_packages: Vec<String>,
        /// Plain-language explanation for the Updates UI.
        reason: String,
    },
    /// `full-upgrade` failed at least one safety check; fall back to `upgrade --with-new-pkgs`.
    Refused {
        /// Plain-language reason why RustGuard refused `full-upgrade`.
        reason: String,
    },
}

/// Result of [`resolve_dynamic_upgrade_plan`]: the selected APT action, simulation, and RustGuard
/// safe-full-upgrade verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicUpgradePlan {
    /// Selected action (`Action::Upgrade` by default, or `Action::FullUpgrade` only when
    /// [`SafeFullUpgradeVerdict::Safe`]).
    pub action: Action,
    /// Simulation for `action`.
    pub apt: AptCheck,
    /// RustGuard verdict explaining whether held-back transitions were unlocked.
    pub verdict: SafeFullUpgradeVerdict,
}

/// Pure, fail-closed RustGuard evaluator deciding whether `full_sim` (`apt-get -s full-upgrade`)
/// is strictly safe to promote over `upgrade_sim` (`apt-get -s upgrade --with-new-pkgs`).
pub fn evaluate_safe_full_upgrade(
    upgrade_sim: &Simulation,
    full_sim: &Simulation,
    manual_pkgs: &BTreeSet<String>,
    held_pkgs: &[String],
    installed: &[dpkg::Package],
) -> SafeFullUpgradeVerdict {
    if upgrade_sim.kept_back.is_empty() || full_sim.changes.len() <= upgrade_sim.changes.len() {
        return SafeFullUpgradeVerdict::NotNeeded;
    }

    if full_sim
        .changes
        .iter()
        .any(|c| c.kind() == ChangeKind::Downgrade)
    {
        return SafeFullUpgradeVerdict::Refused {
            reason: "full-upgrade would downgrade packages".to_owned(),
        };
    }

    let held_set: BTreeSet<&str> = held_pkgs
        .iter()
        .map(|s| normalize_package_name(s))
        .collect();
    for c in &full_sim.changes {
        if held_set.contains(normalize_package_name(&c.name)) {
            return SafeFullUpgradeVerdict::Refused {
                reason: format!("full-upgrade would modify user-held package {}", c.name),
            };
        }
    }
    for r in &full_sim.removals {
        if held_set.contains(normalize_package_name(&r.name)) {
            return SafeFullUpgradeVerdict::Refused {
                reason: format!("full-upgrade would remove user-held package {}", r.name),
            };
        }
    }

    if full_sim.removals.len() > SAFE_FULL_UPGRADE_MAX_REMOVALS {
        return SafeFullUpgradeVerdict::Refused {
            reason: format!(
                "full-upgrade would remove {} packages (exceeds RustGuard transition cap of {})",
                full_sim.removals.len(),
                SAFE_FULL_UPGRADE_MAX_REMOVALS
            ),
        };
    }

    let mut replaced = Vec::with_capacity(full_sim.removals.len());
    for r in &full_sim.removals {
        let base = normalize_package_name(&r.name);
        if manual_pkgs.contains(base) {
            return SafeFullUpgradeVerdict::Refused {
                reason: format!(
                    "full-upgrade would remove manually installed package {}",
                    r.name
                ),
            };
        }
        if !is_safe_transition_support_package(&r.name) {
            return SafeFullUpgradeVerdict::Refused {
                reason: format!(
                    "full-upgrade would remove non-transition package {}",
                    r.name
                ),
            };
        }
        replaced.push(r.name.clone());
    }
    replaced.sort();

    // Run full RustGuard evaluation (desktop/DM/essential/Hyprland lifeline/multilib/Mesa/etc.)
    // in Expert mode so any hard Veto immediately blocks promotion.
    let eval = evaluate(&PlanInput {
        simulation: full_sim,
        installed,
        dpkg_interrupted: false,
        bugs: &[],
        held: &[],
        mode: Mode::Expert,
    });
    if let Some(veto) = eval.findings.iter().find(|f| f.decision == Decision::Veto) {
        return SafeFullUpgradeVerdict::Refused {
            reason: veto.summary.clone(),
        };
    }

    let unlocked_upgrades = full_sim.changes.len().saturating_sub(upgrade_sim.changes.len());
    let reason = if replaced.is_empty() {
        format!("RustGuard unlocked {unlocked_upgrades} additional updates with zero removals.")
    } else {
        format!(
            "RustGuard verified {} obsolete transition support package(s) safe to replace, unlocking {unlocked_upgrades} additional updates.",
            replaced.len()
        )
    };

    SafeFullUpgradeVerdict::Safe {
        unlocked_upgrades,
        replaced_support_packages: replaced,
        reason,
    }
}

/// Dynamically resolves the safest complete APT upgrade plan (strictly read-only).
///
/// 1. Simulates `apt-get upgrade --with-new-pkgs`.
/// 2. If `kept_back` is non-empty, probes `apt-get -s full-upgrade`, `apt-mark showmanual`,
///    `apt-mark showhold`, and `dpkg-query` and evaluates them through
///    [`evaluate_safe_full_upgrade`].
/// 3. Promotes to `Action::FullUpgrade` ONLY when every RustGuard safety guard passes; on any
///    probe error or refusal, fails closed to the `Action::Upgrade` plan.
pub fn resolve_dynamic_upgrade_plan(runner: &dyn CommandRunner) -> DynamicUpgradePlan {
    resolve_dynamic_upgrade_plan_with_lists(runner, None)
}

/// Like [`resolve_dynamic_upgrade_plan`], optionally reading APT package indexes from a
/// persistent unprivileged user [`apt::AptListCache`] while still comparing against live
/// `/var/lib/dpkg/status`.
pub fn resolve_dynamic_upgrade_plan_with_lists(
    runner: &dyn CommandRunner,
    lists_cache: Option<&apt::AptListCache>,
) -> DynamicUpgradePlan {
    let upgrade_check = apt::simulate_with_lists(runner, &Action::Upgrade, lists_cache);
    let AptCheck::Ok(upgrade_sim) = upgrade_check else {
        return DynamicUpgradePlan {
            action: Action::Upgrade,
            apt: upgrade_check,
            verdict: SafeFullUpgradeVerdict::NotNeeded,
        };
    };

    if upgrade_sim.kept_back.is_empty() {
        return DynamicUpgradePlan {
            action: Action::Upgrade,
            apt: AptCheck::Ok(upgrade_sim),
            verdict: SafeFullUpgradeVerdict::NotNeeded,
        };
    }

    let full_sim = match apt::simulate_with_lists(runner, &Action::FullUpgrade, lists_cache) {
        AptCheck::Ok(sim) => sim,
        AptCheck::Failed(reason) | AptCheck::Unknown(reason) => {
            return DynamicUpgradePlan {
                action: Action::Upgrade,
                apt: AptCheck::Ok(upgrade_sim),
                verdict: SafeFullUpgradeVerdict::Refused {
                    reason: format!("full-upgrade simulation unavailable: {reason}"),
                },
            };
        }
    };

    let manual_pkgs = match apt::manual_packages(runner) {
        Ok(m) => m,
        Err(reason) => {
            return DynamicUpgradePlan {
                action: Action::Upgrade,
                apt: AptCheck::Ok(upgrade_sim),
                verdict: SafeFullUpgradeVerdict::Refused {
                    reason: format!("could not verify manually installed packages: {reason}"),
                },
            };
        }
    };
    let held_pkgs = match apt::held(runner) {
        Ok(h) => h,
        Err(reason) => {
            return DynamicUpgradePlan {
                action: Action::Upgrade,
                apt: AptCheck::Ok(upgrade_sim),
                verdict: SafeFullUpgradeVerdict::Refused {
                    reason: format!("could not verify held packages: {reason}"),
                },
            };
        }
    };
    let installed = dpkg::installed(runner).unwrap_or_default();

    let verdict = evaluate_safe_full_upgrade(
        &upgrade_sim,
        &full_sim,
        &manual_pkgs,
        &held_pkgs,
        &installed,
    );
    match verdict {
        SafeFullUpgradeVerdict::Safe { .. } => DynamicUpgradePlan {
            action: Action::FullUpgrade,
            apt: AptCheck::Ok(full_sim),
            verdict,
        },
        other => DynamicUpgradePlan {
            action: Action::Upgrade,
            apt: AptCheck::Ok(upgrade_sim),
            verdict: other,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apt::{self, Change, Removal};
    use crate::testkit::fixtures::{Fixture, SID_CONTAINER};

    fn make_change(name: &str, old: Option<&str>, new: &str) -> Change {
        Change {
            name: name.to_owned(),
            old: old.map(str::to_owned),
            new: new.to_owned(),
            origins: vec!["Debian:unstable".to_owned()],
            arch: Some("amd64".to_owned()),
        }
    }

    fn make_removal(name: &str, version: Option<&str>) -> Removal {
        Removal {
            name: name.to_owned(),
            version: version.map(str::to_owned),
            purge: false,
        }
    }

    fn make_installed(name: &str, version: &str) -> dpkg::Package {
        dpkg::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            arch: "amd64".to_owned(),
            status: "ii ".to_owned(),
            source: name.to_owned(),
        }
    }

    fn base_input<'a>(sim: &'a Simulation, mode: Mode) -> PlanInput<'a> {
        PlanInput {
            simulation: sim,
            installed: &[],
            dpkg_interrupted: false,
            bugs: &[],
            held: &[],
            mode,
        }
    }

    #[test]
    fn clean_sid_fixture_upgrade_is_allowed_with_plain_summary() {
        let fixture = Fixture::load(SID_CONTAINER, "apt_sim_upgrade").expect("fixture");
        let sim = apt::parse_simulation(&fixture.stdout_text()).expect("parse simulation");
        let eval = evaluate(&base_input(&sim, Mode::Simple));

        assert_eq!(eval.overall, Decision::Allow);
        assert!(eval.findings.is_empty());
        assert_eq!(
            eval.summary,
            "7 updates are ready. Nothing will be removed."
        );
        assert_eq!(eval.fingerprint.as_str().len(), 64);

        let consent = Consent::approve(&eval).expect("clean plan should be approvable");
        assert_eq!(consent.fingerprint, eval.fingerprint);
        assert!(!consent.overrode_holds);
    }

    #[test]
    fn plasma_6_disaster_is_vetoed_and_cannot_be_overridden() {
        let sim = Simulation {
            changes: vec![make_change("libqt6core6t64", Some("6.7.2-1"), "6.8.2-1")],
            removals: vec![
                make_removal("plasma-workspace", Some("4:6.2.4-1")),
                make_removal("kde-plasma-desktop", Some("5:155")),
                make_removal("sddm:amd64", Some("0.21.0-3")),
            ],
            ..Simulation::default()
        };

        let eval = evaluate(&base_input(&sim, Mode::Expert));
        assert_eq!(eval.overall, Decision::Veto);
        assert!(eval.findings.iter().any(|f| f.category
            == FindingCategory::DesktopMetapackageRemoval
            && f.decision == Decision::Veto
            && f.packages.contains(&"plasma-workspace".to_owned())
            && f.packages.contains(&"kde-plasma-desktop".to_owned())));
        assert!(
            eval.findings
                .iter()
                .any(|f| f.category == FindingCategory::DisplayManagerRemoval
                    && f.decision == Decision::Veto
                    && f.packages.contains(&"sddm:amd64".to_owned()))
        );

        assert!(Consent::approve(&eval).is_err());
        assert!(Consent::approve_overriding_holds(&eval).is_err());
    }

    #[test]
    fn protected_desktops_dms_and_essential_packages_are_vetoed() {
        for (pkg, expected_category) in [
            ("gdm3", FindingCategory::DisplayManagerRemoval),
            (
                "task-kde-desktop",
                FindingCategory::DesktopMetapackageRemoval,
            ),
            (
                "task-gnome-desktop",
                FindingCategory::DesktopMetapackageRemoval,
            ),
            ("task-desktop", FindingCategory::DesktopMetapackageRemoval),
            ("hyprland", FindingCategory::DesktopMetapackageRemoval),
            ("systemd", FindingCategory::EssentialSystemRemoval),
            ("libc6:amd64", FindingCategory::EssentialSystemRemoval),
        ] {
            let sim = Simulation {
                removals: vec![make_removal(pkg, Some("1.0-1"))],
                ..Simulation::default()
            };
            let eval = evaluate(&base_input(&sim, Mode::Expert));
            assert_eq!(eval.overall, Decision::Veto, "expected veto for {pkg}");
            assert!(
                eval.findings
                    .iter()
                    .any(|f| f.category == expected_category && f.decision == Decision::Veto),
                "expected {expected_category:?} for {pkg}, got {:?}",
                eval.findings
            );
            assert!(Consent::approve_overriding_holds(&eval).is_err());
        }
    }

    #[test]
    fn pure_lib_transition_is_hold_and_overridable_in_both_modes() {
        let sim = Simulation {
            changes: vec![make_change("libfoo2", None, "2.0-1")],
            removals: vec![make_removal("libfoo1", Some("1.0-1"))],
            ..Simulation::default()
        };

        for mode in [Mode::Simple, Mode::Expert] {
            let eval = evaluate(&base_input(&sim, mode));
            assert_eq!(eval.overall, Decision::Hold, "mode {mode:?}");
            assert_eq!(eval.findings.len(), 1);
            assert_eq!(
                eval.findings[0].category,
                FindingCategory::UnexpectedRemoval
            );
            assert!(
                eval.findings[0].detail.contains("Library ABI transition"),
                "expected transition hint in detail: {}",
                eval.findings[0].detail
            );

            assert!(Consent::approve(&eval).is_err());
            let consent = Consent::approve_overriding_holds(&eval)
                .expect("pure lib transition hold should be overridable");
            assert!(consent.overrode_holds);
            assert_eq!(consent.fingerprint, eval.fingerprint);
        }
    }

    #[test]
    fn user_app_or_five_lib_removals_veto_in_simple_and_hold_in_expert() {
        let installed = vec![make_installed("gimp", "3.0.0-1")];
        let app_sim = Simulation {
            removals: vec![make_removal("gimp", Some("3.0.0-1"))],
            ..Simulation::default()
        };

        let simple_app = evaluate(&PlanInput {
            installed: &installed,
            ..base_input(&app_sim, Mode::Simple)
        });
        assert_eq!(simple_app.overall, Decision::Veto);
        assert!(simple_app.findings[0].detail.contains("gimp (3.0.0-1)"));
        assert!(Consent::approve_overriding_holds(&simple_app).is_err());

        let expert_app = evaluate(&PlanInput {
            installed: &installed,
            ..base_input(&app_sim, Mode::Expert)
        });
        assert_eq!(expert_app.overall, Decision::Hold);
        assert!(Consent::approve_overriding_holds(&expert_app).is_ok());

        let many_libs_sim = Simulation {
            changes: vec![make_change("libnew2", None, "2.0-1")],
            removals: vec![
                make_removal("liba1", Some("1.0-1")),
                make_removal("libb1", Some("1.0-1")),
                make_removal("libc1", Some("1.0-1")),
                make_removal("libd1", Some("1.0-1")),
                make_removal("libe1", Some("1.0-1")),
            ],
            ..Simulation::default()
        };

        let simple_many = evaluate(&base_input(&many_libs_sim, Mode::Simple));
        assert_eq!(simple_many.overall, Decision::Veto);
        assert!(Consent::approve_overriding_holds(&simple_many).is_err());

        let expert_many = evaluate(&base_input(&many_libs_sim, Mode::Expert));
        assert_eq!(expert_many.overall, Decision::Hold);
        assert!(Consent::approve_overriding_holds(&expert_many).is_ok());
    }

    #[test]
    fn downgrade_is_hold_while_held_changed_and_dpkg_interrupted_are_veto() {
        let downgrade_sim = Simulation {
            changes: vec![make_change("mesa-vulkan-drivers", Some("24.3-1"), "24.2-1")],
            ..Simulation::default()
        };
        let dg_eval = evaluate(&base_input(&downgrade_sim, Mode::Simple));
        assert_eq!(dg_eval.overall, Decision::Hold);
        assert_eq!(
            dg_eval.findings[0].category,
            FindingCategory::PackageDowngrade
        );
        assert!(Consent::approve(&dg_eval).is_err());
        assert!(Consent::approve_overriding_holds(&dg_eval).is_ok());

        let held_sim = Simulation {
            changes: vec![make_change("bash", Some("5.3-4"), "5.3-4+b1")],
            held_changed: vec!["bash".to_owned()],
            ..Simulation::default()
        };
        let held_eval = evaluate(&base_input(&held_sim, Mode::Expert));
        assert_eq!(held_eval.overall, Decision::Veto);
        assert!(
            held_eval
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::UserHeldChanged)
        );
        assert!(Consent::approve_overriding_holds(&held_eval).is_err());

        let clean_sim = Simulation {
            changes: vec![make_change("bash", Some("5.3-4"), "5.3-4+b1")],
            ..Simulation::default()
        };
        let interrupted_eval = evaluate(&PlanInput {
            dpkg_interrupted: true,
            ..base_input(&clean_sim, Mode::Expert)
        });
        assert_eq!(interrupted_eval.overall, Decision::Veto);
        assert!(
            interrupted_eval
                .findings
                .iter()
                .any(|f| f.category == FindingCategory::InterruptedDpkg)
        );
        assert!(Consent::approve_overriding_holds(&interrupted_eval).is_err());
    }

    #[test]
    fn bugs_distinguish_serious_hold_from_minor_warn() {
        let sim = Simulation {
            changes: vec![
                make_change("rspamd:amd64", Some("4.1.4-1"), "4.1.5-1"),
                make_change("dash", Some("0.5.12-12"), "0.5.12-13"),
            ],
            ..Simulation::default()
        };

        let serious_bugs = vec![Bug {
            package: "rspamd".to_owned(),
            number: 1040043,
            title: "[serious] rspamd segfaults on startup".to_owned(),
        }];
        let eval_serious = evaluate(&PlanInput {
            bugs: &serious_bugs,
            ..base_input(&sim, Mode::Simple)
        });
        assert_eq!(eval_serious.overall, Decision::Hold);
        assert_eq!(
            eval_serious.findings[0].category,
            FindingCategory::ReleaseCriticalBug
        );
        assert!(Consent::approve(&eval_serious).is_err());
        assert!(Consent::approve_overriding_holds(&eval_serious).is_ok());

        let minor_bugs = vec![Bug {
            package: "dash".to_owned(),
            number: 1040099,
            title: "[minor] typo in manual page".to_owned(),
        }];
        let eval_minor = evaluate(&PlanInput {
            bugs: &minor_bugs,
            ..base_input(&sim, Mode::Simple)
        });
        assert_eq!(eval_minor.overall, Decision::Warn);
        assert_eq!(
            eval_minor.findings[0].category,
            FindingCategory::ReleaseCriticalBug
        );
        assert!(Consent::approve(&eval_minor).is_ok());
    }

    #[test]
    fn held_transition_judgement_produces_warn_finding() {
        let sim = Simulation {
            changes: vec![make_change("bash", Some("5.3-4"), "5.3-4+b1")],
            ..Simulation::default()
        };
        let held = vec![held::Judgement {
            package: "gimp".to_owned(),
            source: Some("gimp".to_owned()),
            verdict: Verdict::Transition {
                transition: "babl-abi".to_owned(),
                affected: 41,
                removes: vec!["libbabl-0.1-0".to_owned()],
            },
            feed_unchecked: false,
            age_days: Some(3),
            why_not: None,
        }];

        let eval = evaluate(&PlanInput {
            held: &held,
            ..base_input(&sim, Mode::Simple)
        });
        assert_eq!(eval.overall, Decision::Warn);
        assert_eq!(eval.findings.len(), 1);
        assert_eq!(eval.findings[0].category, FindingCategory::ActiveTransition);
        assert!(eval.findings[0].detail.contains("babl-abi"));
        assert!(Consent::approve(&eval).is_ok());
    }

    #[test]
    fn fingerprint_is_order_independent_and_verify_drift_detects_changes() {
        let sim_a = Simulation {
            changes: vec![
                make_change("bash", Some("5.3-4"), "5.3-4+b1"),
                make_change("dash", Some("0.5.12-12"), "0.5.12-13"),
            ],
            removals: vec![
                make_removal("libfoo1", Some("1.0-1")),
                make_removal("libbar1", Some("2.0-1")),
            ],
            held_changed: vec!["zlib1g".to_owned(), "apt".to_owned()],
            ..Simulation::default()
        };

        let sim_b = Simulation {
            changes: vec![
                make_change("dash", Some("0.5.12-12"), "0.5.12-13"),
                make_change("bash", Some("5.3-4"), "5.3-4+b1"),
            ],
            removals: vec![
                make_removal("libbar1", Some("2.0-1")),
                make_removal("libfoo1", Some("1.0-1")),
            ],
            held_changed: vec!["apt".to_owned(), "zlib1g".to_owned()],
            ..Simulation::default()
        };

        let fp_a = PlanFingerprint::from_simulation(&sim_a);
        let fp_b = PlanFingerprint::from_simulation(&sim_b);
        assert_eq!(fp_a, fp_b);
        assert_eq!(fp_a.to_string(), fp_a.as_str());
        assert!(verify_drift(&fp_a, &sim_b).is_ok());

        let mut sim_changed_version = sim_b.clone();
        sim_changed_version.changes[0].new = "0.5.12-14".to_owned();
        let drift_err =
            verify_drift(&fp_a, &sim_changed_version).expect_err("version drift must be caught");
        assert_eq!(drift_err.decision, Decision::Veto);
        assert_eq!(drift_err.category, FindingCategory::PlanDrift);

        let mut sim_added_pkg = sim_b;
        sim_added_pkg
            .changes
            .push(make_change("less", None, "710-1"));
        let drift_err2 =
            verify_drift(&fp_a, &sim_added_pkg).expect_err("package drift must be caught");
        assert_eq!(drift_err2.decision, Decision::Veto);
        assert_eq!(drift_err2.category, FindingCategory::PlanDrift);
    }

    #[test]
    fn sha256_matches_standard_test_vector() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn evaluate_with_nvidia_vetoes_mismatch_non_overridably_and_allows_coherent_fix() {
        let sim = Simulation {
            changes: vec![make_change(
                "cachyos-nvidia-userspace-norse",
                Some("620.60.01-1norse1"),
                "620.73.04-1norse1",
            )],
            ..Simulation::default()
        };

        // Without guard, evaluate_with_nvidia matches evaluate().
        let plain = evaluate_with_nvidia(&base_input(&sim, Mode::Expert), None);
        assert_eq!(plain, evaluate(&base_input(&sim, Mode::Expert)));
        assert_eq!(plain.overall, Decision::Allow);

        // With guard showing running kernel at 620.60.01 and no matching DKMS/prebuilt/bundle ->
        // non-overridable VETO even in Expert mode.
        let guard = NvidiaTransactionGuard {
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
        let vetoed = evaluate_with_nvidia(&base_input(&sim, Mode::Expert), Some(&guard));
        assert_eq!(vetoed.overall, Decision::Veto);
        assert!(vetoed.findings.iter().any(|f| {
            f.category == FindingCategory::NvidiaVersionMismatch && f.decision == Decision::Veto
        }));
        assert!(Consent::approve(&vetoed).is_err());
        let override_err = Consent::approve_overriding_holds(&vetoed)
            .expect_err("NvidiaVersionMismatch veto must never be overridable");
        assert_eq!(
            override_err.category,
            FindingCategory::NvidiaVersionMismatch
        );

        // When a coherent bundle for 620.73.04 is included, the guard allows the plan cleanly.
        let mut coherent_guard = guard;
        coherent_guard.coherent_bundle_version = Some("620.73.04".to_owned());
        let allowed = evaluate_with_nvidia(&base_input(&sim, Mode::Simple), Some(&coherent_guard));
        assert_eq!(allowed.overall, Decision::Allow);
        assert!(allowed.findings.is_empty());
        assert!(Consent::approve(&allowed).is_ok());
    }

    #[test]
    fn franken_debian_risk_vetoes_foreign_origins_ld_so_conf_and_base_overwrites_non_overridably() {
        for foreign in [
            "Ubuntu:noble",
            "LinuxMint:wilma",
            "Pop:jammy",
            "Kali:kali-rolling",
            "MX:bookworm",
            "https://ppa.launchpad.net/kisak/kisak-mesa/ubuntu",
            "LP-PPA-kisak-kisak-mesa:noble",
            "LP-PPA-oibaf-graphics-drivers:noble",
        ] {
            let mut ch = make_change("mesa-vulkan-drivers", Some("24.3-1"), "25.0-1");
            ch.origins = vec![foreign.to_owned()];
            let sim = Simulation {
                changes: vec![ch],
                ..Simulation::default()
            };
            let findings = detect_franken_debian_findings(&sim, None);
            assert_eq!(findings.len(), 1, "expected veto for origin {foreign}");
            assert_eq!(findings[0].decision, Decision::Veto);
            assert_eq!(findings[0].category, FindingCategory::FrankenDebianRisk);
        }

        // Clean Debian origins and managed/standard ld.so.conf.d + /opt paths pass cleanly.
        let clean_sim = Simulation {
            changes: vec![make_change("bash", Some("5.3-4"), "5.3-4+b1")],
            ..Simulation::default()
        };
        let clean_state = FrankenDebianState {
            extra_apt_origins: vec!["Debian:unstable".to_owned(), "Debian:testing".to_owned()],
            ld_so_conf_files: vec![
                LdSoConfEntry {
                    path: "/etc/ld.so.conf.d/x86_64-linux-gnu.conf".to_owned(),
                    contents: "/usr/local/lib/x86_64-linux-gnu\n".to_owned(),
                },
                LdSoConfEntry {
                    path: "/etc/ld.so.conf.d/99-debian-update.conf".to_owned(),
                    contents: format!("{LD_SO_CONF_MANAGED_MARKER}\n/opt/custom/lib\n"),
                },
            ],
            third_party_paths: vec!["/opt/vendor/lib/libfoo.so".to_owned()],
            distro: None,
        };
        assert!(detect_franken_debian_findings(&clean_sim, Some(&clean_state)).is_empty());

        // Unmanaged ld.so.conf.d and Debian base overwrites trigger Veto.
        let dirty_state = FrankenDebianState {
            extra_apt_origins: Vec::new(),
            ld_so_conf_files: vec![LdSoConfEntry {
                path: "/etc/ld.so.conf.d/99-unmanaged.conf".to_owned(),
                contents: "/opt/thirdparty/lib\n".to_owned(),
            }],
            third_party_paths: vec![
                "/usr/lib/x86_64-linux-gnu/libGL.so.1".to_owned(),
                "/etc/profile.d/thirdparty.sh".to_owned(),
            ],
            distro: None,
        };
        let eval = evaluate_system_guard(
            &base_input(&clean_sim, Mode::Expert),
            &SystemGuardContext {
                franken_debian: Some(&dirty_state),
                ..SystemGuardContext::default()
            },
        );
        assert_eq!(eval.overall, Decision::Veto);
        assert_eq!(
            eval.findings
                .iter()
                .filter(|f| f.category == FindingCategory::FrankenDebianRisk)
                .count(),
            2
        );
        assert!(Consent::approve(&eval).is_err());
        let err = Consent::approve_overriding_holds(&eval)
            .expect_err("FrankenDebianRisk must never be overridable");
        assert_eq!(err.category, FindingCategory::FrankenDebianRisk);

        // Even a synthetic Hold finding with FrankenDebianRisk cannot be overridden.
        let synthetic = PlanEvaluation {
            overall: Decision::Hold,
            findings: vec![PlanFinding {
                decision: Decision::Hold,
                category: FindingCategory::FrankenDebianRisk,
                packages: Vec::new(),
                summary: "synthetic".to_owned(),
                detail: "synthetic".to_owned(),
            }],
            fingerprint: PlanFingerprint::from_simulation(&clean_sim),
            summary: "synthetic".to_owned(),
        };
        assert!(Consent::approve_overriding_holds(&synthetic).is_err());
    }

    #[test]
    fn multilib_skew_vetoes_direct_skew_and_protected_removals_and_warns_partial_or_soname_skew() {
        // 1. Direct amd64/i386 version skew in the same transaction -> Veto.
        let mut amd64 = make_change("libgl1:amd64", Some("1.7.0-1"), "1.7.0-2");
        amd64.arch = Some("amd64".to_owned());
        let mut i386 = make_change("libgl1:i386", Some("1.7.0-1"), "1.7.0-1+b1");
        i386.arch = Some("i386".to_owned());
        let skew_sim = Simulation {
            changes: vec![amd64, i386],
            ..Simulation::default()
        };
        let skew_findings = detect_multilib_skew(&skew_sim, &[]);
        assert_eq!(skew_findings.len(), 1);
        assert_eq!(skew_findings[0].decision, Decision::Veto);
        assert_eq!(skew_findings[0].category, FindingCategory::MultilibSkew);
        assert!(skew_findings[0].packages.contains(&"libgl1".to_owned()));

        // 2. Enabling :i386 proposes removing protected :amd64 audio/desktop packages -> Veto.
        let mut wine_i386 = make_change("libwine:i386", None, "10.0-1");
        wine_i386.arch = Some("i386".to_owned());
        let removal_sim = Simulation {
            changes: vec![wine_i386],
            removals: vec![
                make_removal("pipewire:amd64", Some("1.2.7-1")),
                make_removal("plasma-desktop", Some("4:6.2.4-1")),
            ],
            ..Simulation::default()
        };
        let removal_findings = detect_multilib_skew(&removal_sim, &[]);
        assert_eq!(removal_findings.len(), 1);
        assert_eq!(removal_findings[0].decision, Decision::Veto);
        assert_eq!(removal_findings[0].category, FindingCategory::MultilibSkew);
        assert!(
            removal_findings[0]
                .packages
                .contains(&"pipewire:amd64".to_owned())
        );

        // 3. Partial multilib upgrade against installed :i386 sibling -> Warn.
        let installed = vec![dpkg::Package {
            name: "mesa-vulkan-drivers".to_owned(),
            version: "24.3.1-1".to_owned(),
            arch: "i386".to_owned(),
            status: "ii ".to_owned(),
            source: "mesa".to_owned(),
        }];
        let mut mesa_amd64 = make_change("mesa-vulkan-drivers:amd64", Some("24.3.1-1"), "25.0.0-1");
        mesa_amd64.arch = Some("amd64".to_owned());
        let partial_sim = Simulation {
            changes: vec![mesa_amd64],
            ..Simulation::default()
        };
        let partial_findings = detect_multilib_skew(&partial_sim, &installed);
        assert_eq!(partial_findings.len(), 1);
        assert_eq!(partial_findings[0].decision, Decision::Warn);
        assert_eq!(partial_findings[0].category, FindingCategory::MultilibSkew);

        // 4. Soname divergence in transaction -> Warn.
        let mut lib_a = make_change("libfoo2:amd64", None, "2.0-1");
        lib_a.arch = Some("amd64".to_owned());
        let mut lib_i = make_change("libfoo1:i386", None, "1.0-1");
        lib_i.arch = Some("i386".to_owned());
        let soname_sim = Simulation {
            changes: vec![lib_a, lib_i],
            ..Simulation::default()
        };
        let soname_findings = detect_multilib_skew(&soname_sim, &[]);
        assert_eq!(soname_findings.len(), 1);
        assert_eq!(soname_findings[0].decision, Decision::Warn);
        assert!(soname_findings[0].detail.contains("soname divergence"));

        // 5. Aligned amd64 + i386 upgrade -> clean.
        let mut ok_a = make_change("libgl1:amd64", Some("1.7.0-1"), "1.7.0-2");
        ok_a.arch = Some("amd64".to_owned());
        let mut ok_i = make_change("libgl1:i386", Some("1.7.0-1"), "1.7.0-2");
        ok_i.arch = Some("i386".to_owned());
        let ok_sim = Simulation {
            changes: vec![ok_a, ok_i],
            ..Simulation::default()
        };
        assert!(detect_multilib_skew(&ok_sim, &[]).is_empty());
    }

    #[test]
    fn dmem_vram_prereq_warns_on_missing_cgroup_old_or_closed_nvidia_and_desktop_mismatch() {
        let plain_sim = Simulation {
            changes: vec![make_change("bash", Some("5.3-4"), "5.3-4+b1")],
            ..Simulation::default()
        };
        let bad_ctx = DmemVramContext {
            dmem_cgroup_supported: false,
            nvidia_driver_version: Some("580.95.05".to_owned()),
            nvidia_open_kernel_module: Some(false),
            active_desktop: Some("kde".to_owned()),
            booster_target_desktop: Some("hyprland".to_owned()),
        };

        // Without any booster planned or installed -> no finding.
        assert!(detect_dmem_vram_prereq(&plain_sim, &[], &bad_ctx).is_empty());

        // With dmemcg-booster installed -> Warn listing all unmet prerequisites.
        let installed = vec![make_installed("dmemcg-booster", "0.2.0-1")];
        let findings = detect_dmem_vram_prereq(&plain_sim, &installed, &bad_ctx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].decision, Decision::Warn);
        assert_eq!(findings[0].category, FindingCategory::DmemVramPrereq);
        assert!(findings[0].detail.contains("dmem"));
        assert!(findings[0].detail.contains("closed-source"));
        assert!(findings[0].detail.contains("615+"));
        assert!(findings[0].detail.contains("desktop mismatch"));

        // With all prerequisites satisfied -> no finding.
        let good_ctx = DmemVramContext {
            dmem_cgroup_supported: true,
            nvidia_driver_version: Some("620.60.01".to_owned()),
            nvidia_open_kernel_module: Some(true),
            active_desktop: Some("hyprland".to_owned()),
            booster_target_desktop: Some("hyprland".to_owned()),
        };
        assert!(detect_dmem_vram_prereq(&plain_sim, &installed, &good_ctx).is_empty());
    }

    #[test]
    fn noctalia_hyprland_skew_warns_on_minor_or_major_shift_only() {
        let noctalia = vec![make_installed("noctalia", "0.57.0-1local1")];

        // Patch-only update (0.57.1 -> 0.57.2) -> no warning.
        let patch_sim = Simulation {
            changes: vec![make_change("hyprland", Some("0.57.1-1"), "0.57.2-1")],
            ..Simulation::default()
        };
        assert!(detect_noctalia_hyprland_skew(&patch_sim, &noctalia).is_empty());

        // Minor shift (0.57.2 -> 0.58.0) -> Warn.
        let minor_sim = Simulation {
            changes: vec![make_change("hyprland", Some("0.57.2-1"), "0.58.0-1")],
            ..Simulation::default()
        };
        let minor_findings = detect_noctalia_hyprland_skew(&minor_sim, &noctalia);
        assert_eq!(minor_findings.len(), 1);
        assert_eq!(minor_findings[0].decision, Decision::Warn);
        assert_eq!(
            minor_findings[0].category,
            FindingCategory::NoctaliaHyprlandSkew
        );
        assert!(minor_findings[0].detail.contains("Rebuild"));

        // Major shift (0.58.0 -> 1.0.0) -> Warn.
        let major_sim = Simulation {
            changes: vec![make_change("hyprland", Some("0.58.0-1"), "1.0.0-1")],
            ..Simulation::default()
        };
        let major_findings = detect_noctalia_hyprland_skew(&major_sim, &noctalia);
        assert_eq!(major_findings.len(), 1);
        assert_eq!(major_findings[0].decision, Decision::Warn);

        // Minor shift without Noctalia installed -> no warning.
        assert!(detect_noctalia_hyprland_skew(&minor_sim, &[]).is_empty());
    }

    #[test]
    fn evaluate_system_guard_combines_all_guards_cleanly() {
        let sim = Simulation {
            changes: vec![make_change("hyprland", Some("0.57.2-1"), "0.58.0-1")],
            ..Simulation::default()
        };
        let installed = vec![
            make_installed("noctalia", "0.57.0-1local1"),
            make_installed("dmemcg-booster", "0.1.0-1"),
        ];
        let dmem = DmemVramContext {
            dmem_cgroup_supported: false,
            nvidia_driver_version: Some("620.60.01".to_owned()),
            nvidia_open_kernel_module: Some(true),
            active_desktop: Some("hyprland".to_owned()),
            booster_target_desktop: Some("hyprland".to_owned()),
        };
        let eval = evaluate_system_guard(
            &PlanInput {
                installed: &installed,
                ..base_input(&sim, Mode::Simple)
            },
            &SystemGuardContext {
                dmem_vram: Some(&dmem),
                ..SystemGuardContext::default()
            },
        );
        assert_eq!(eval.overall, Decision::Warn);
        assert!(
            eval.findings
                .iter()
                .any(|f| f.category == FindingCategory::DmemVramPrereq)
        );
        assert!(
            eval.findings
                .iter()
                .any(|f| f.category == FindingCategory::NoctaliaHyprlandSkew)
        );
        assert!(Consent::approve(&eval).is_ok());
    }

    #[test]
    fn amd_dkms_conflict_vetoes_and_cannot_be_overridden() {
        let sim = Simulation {
            changes: vec![Change {
                name: "amdgpu-dkms".to_owned(),
                old: None,
                new: "6.10.5".to_owned(),
                origins: vec!["repo.radeon.com/amdgpu".to_owned()],
                arch: Some("all".to_owned()),
            }],
            ..Simulation::default()
        };
        let amd_ctx = AmdPlanContext {
            running_kernel: Some("6.18.2-2-cachyos".to_owned()),
            amd_gpu_present: true,
            desktop_host: true,
            installed: Vec::new(),
        };
        let findings = detect_amd_findings(&sim, &amd_ctx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].decision, Decision::Veto);
        assert_eq!(findings[0].category, FindingCategory::AmdGpuDkmsConflict);

        let eval = evaluate_system_guard(
            &base_input(&sim, Mode::Expert),
            &SystemGuardContext {
                amd: Some(&amd_ctx),
                ..SystemGuardContext::default()
            },
        );
        assert_eq!(eval.overall, Decision::Veto);
        let err = Consent::approve_overriding_holds(&eval).expect_err("must not override");
        assert_eq!(err.category, FindingCategory::AmdGpuDkmsConflict);

        // Non-Debian mesa-amdgpu-* also triggers AmdGpuDkmsConflict even on an older kernel.
        let mesa_amdgpu_sim = Simulation {
            changes: vec![Change {
                name: "mesa-amdgpu-vulkan-drivers".to_owned(),
                old: None,
                new: "24.2.0".to_owned(),
                origins: vec!["Ubuntu:noble".to_owned()],
                arch: Some("amd64".to_owned()),
            }],
            ..Simulation::default()
        };
        let older_ctx = AmdPlanContext {
            running_kernel: Some("6.12.0-amd64".to_owned()),
            amd_gpu_present: true,
            desktop_host: true,
            installed: Vec::new(),
        };
        let mesa_findings = detect_amd_findings(&mesa_amdgpu_sim, &older_ctx);
        assert_eq!(mesa_findings.len(), 1);
        assert_eq!(mesa_findings[0].decision, Decision::Veto);
        assert_eq!(
            mesa_findings[0].category,
            FindingCategory::AmdGpuDkmsConflict
        );
    }

    #[test]
    fn mesa_multiarch_skew_holds_on_desync_and_vetoes_desktop_libgbm1_removal() {
        let desync_sim = Simulation {
            changes: vec![
                Change {
                    name: "mesa-vulkan-drivers:amd64".to_owned(),
                    old: Some("26.1.6-1".to_owned()),
                    new: "26.2.6-1".to_owned(),
                    origins: vec!["Debian:unstable".to_owned()],
                    arch: Some("amd64".to_owned()),
                },
                Change {
                    name: "mesa-vulkan-drivers:i386".to_owned(),
                    old: Some("26.1.6-1".to_owned()),
                    new: "26.1.6-2".to_owned(),
                    origins: vec!["Debian:unstable".to_owned()],
                    arch: Some("i386".to_owned()),
                },
            ],
            ..Simulation::default()
        };
        let ctx = AmdPlanContext {
            running_kernel: Some("7.3.5-1-amd64".to_owned()),
            amd_gpu_present: true,
            desktop_host: true,
            installed: Vec::new(),
        };
        let findings = detect_amd_findings(&desync_sim, &ctx);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].decision, Decision::Hold);
        assert_eq!(findings[0].category, FindingCategory::MesaMultiarchSkew);

        // Removing libgbm1 on a desktop host escalates to Veto.
        let remove_gbm_sim = Simulation {
            removals: vec![Removal {
                name: "libgbm1".to_owned(),
                version: Some("26.2.6-1".to_owned()),
                purge: false,
            }],
            ..Simulation::default()
        };
        let gbm_findings = detect_amd_findings(&remove_gbm_sim, &ctx);
        assert_eq!(gbm_findings.len(), 1);
        assert_eq!(gbm_findings[0].decision, Decision::Veto);
        assert_eq!(gbm_findings[0].category, FindingCategory::MesaMultiarchSkew);
    }

    #[test]
    fn rocm_transition_breakage_detects_hip5_removal_and_opencl_conflict() {
        let hip5_sim = Simulation {
            changes: vec![make_change("libamdhip64-5", None, "5.7.1-7")],
            ..Simulation::default()
        };
        let ctx = AmdPlanContext {
            running_kernel: Some("7.3.5-1-amd64".to_owned()),
            amd_gpu_present: true,
            desktop_host: true,
            installed: vec![make_installed("libhsa-runtime64-1", "6.4.3+dfsg-5")],
        };
        let hip5_findings = detect_amd_findings(&hip5_sim, &ctx);
        assert_eq!(hip5_findings.len(), 1);
        assert_eq!(hip5_findings[0].decision, Decision::Hold);
        assert_eq!(
            hip5_findings[0].category,
            FindingCategory::RocmTransitionBreakage
        );

        let ocl_sim = Simulation {
            changes: vec![make_change("rocm-opencl-icd", None, "6.4.3-6")],
            removals: vec![Removal {
                name: "mesa-opencl-icd".to_owned(),
                version: Some("26.2.6-1".to_owned()),
                purge: false,
            }],
            ..Simulation::default()
        };
        let ocl_ctx = AmdPlanContext {
            installed: vec![make_installed("mesa-opencl-icd", "26.2.6-1")],
            ..ctx
        };
        let ocl_findings = detect_amd_findings(&ocl_sim, &ocl_ctx);
        assert_eq!(ocl_findings.len(), 1);
        assert_eq!(ocl_findings[0].decision, Decision::Hold);
        assert_eq!(
            ocl_findings[0].category,
            FindingCategory::RocmTransitionBreakage
        );
    }

    #[test]
    fn eac_non_overridable_categories_refuse_consent_override_even_if_marked_hold() {
        let sim = Simulation::default();
        let fp = PlanFingerprint::from_simulation(&sim);

        for cat in [
            FindingCategory::EacSignatureOverwriteVeto,
            FindingCategory::EacNvidiaAbiSkew,
            FindingCategory::EacUnsupportedBootloader,
        ] {
            let eval = PlanEvaluation {
                overall: Decision::Hold,
                findings: vec![PlanFinding {
                    decision: Decision::Hold,
                    category: cat,
                    packages: vec!["linux-cachyos-eac".to_owned()],
                    summary: "EAC hard safety veto.".to_owned(),
                    detail: "Must never be overridden by approve_overriding_holds.".to_owned(),
                }],
                fingerprint: fp.clone(),
                summary: "Blocked.".to_owned(),
            };
            let err = Consent::approve_overriding_holds(&eval)
                .expect_err("non-overridable EAC category must reject override");
            assert_eq!(err.category, cat);
        }

        // Advisory/confirmation holds (LUKS PCR warning, DKMS lockdown conflict) allow explicit override
        // when decision is Hold, while Veto still blocks.
        for cat in [
            FindingCategory::EacLuksPcrWarning,
            FindingCategory::EacDkmsLockdownConflict,
        ] {
            let hold_eval = PlanEvaluation {
                overall: Decision::Hold,
                findings: vec![PlanFinding {
                    decision: Decision::Hold,
                    category: cat,
                    packages: Vec::new(),
                    summary: "Explicit user acknowledgement required.".to_owned(),
                    detail: "Recovery key or DKMS notice.".to_owned(),
                }],
                fingerprint: fp.clone(),
                summary: "Hold.".to_owned(),
            };
            let consent = Consent::approve_overriding_holds(&hold_eval)
                .expect("Hold for advisory EAC category should allow explicit override");
            assert!(consent.overrode_holds);
        }
    }

    #[test]
    fn safe_full_upgrade_allows_auto_transition_libs_and_blocks_manual_or_apps() {
        let mut upgrade_sim = Simulation::default();
        upgrade_sim.changes.push(Change {
            name: "curl".to_owned(),
            old: Some("8.10-1".to_owned()),
            new: "8.11-1".to_owned(),
            origins: vec!["Debian:unstable".to_owned()],
            arch: Some("amd64".to_owned()),
        });
        upgrade_sim.kept_back = vec!["perl".to_owned(), "libkirigami6".to_owned()];

        let mut full_sim = upgrade_sim.clone();
        full_sim.kept_back.clear();
        full_sim.changes.push(Change {
            name: "perl".to_owned(),
            old: Some("5.42-1".to_owned()),
            new: "5.44-1".to_owned(),
            origins: vec!["Debian:unstable".to_owned()],
            arch: Some("amd64".to_owned()),
        });
        full_sim.removals = vec![
            Removal {
                name: "libperl5.42".to_owned(),
                version: Some("5.42-1".to_owned()),
                purge: false,
            },
            Removal {
                name: "perl-modules-5.42".to_owned(),
                version: Some("5.42-1".to_owned()),
                purge: false,
            },
            Removal {
                name: "libkirigamipolyfill6".to_owned(),
                version: Some("6.30-1".to_owned()),
                purge: false,
            },
            Removal {
                name: "libkmime-data".to_owned(),
                version: Some("25.08-1".to_owned()),
                purge: false,
            },
            Removal {
                name: "python3-pkg-resources".to_owned(),
                version: Some("75-1".to_owned()),
                purge: false,
            },
            Removal {
                name: "sse2-support:i386".to_owned(),
                version: Some("28".to_owned()),
                purge: false,
            },
        ];

        // 1. All 6 auto-installed transition packages -> Safe!
        let mut manual = BTreeSet::from(["dolphin".to_owned(), "plasma-desktop".to_owned()]);
        let verdict = evaluate_safe_full_upgrade(&upgrade_sim, &full_sim, &manual, &[], &[]);
        assert!(
            matches!(
                verdict,
                SafeFullUpgradeVerdict::Safe {
                    unlocked_upgrades: 1,
                    ref replaced_support_packages,
                    ..
                } if replaced_support_packages.len() == 6
            ),
            "expected Safe, got {verdict:?}"
        );

        // 2. If any removed package is manually installed -> Refused!
        manual.insert("python3-pkg-resources".to_owned());
        let refused_manual =
            evaluate_safe_full_upgrade(&upgrade_sim, &full_sim, &manual, &[], &[]);
        assert!(
            matches!(refused_manual, SafeFullUpgradeVerdict::Refused { ref reason } if reason.contains("manually installed")),
            "expected manual refusal, got {refused_manual:?}"
        );
        manual.remove("python3-pkg-resources");

        // 3. If a non-transition user app (e.g. dolphin) would be removed -> Refused!
        let mut bad_app_sim = full_sim.clone();
        bad_app_sim.removals.push(Removal {
            name: "dolphin".to_owned(),
            version: Some("26.08-1".to_owned()),
            purge: false,
        });
        let refused_app =
            evaluate_safe_full_upgrade(&upgrade_sim, &bad_app_sim, &BTreeSet::new(), &[], &[]);
        assert!(
            matches!(refused_app, SafeFullUpgradeVerdict::Refused { ref reason } if reason.contains("non-transition")),
            "expected app refusal, got {refused_app:?}"
        );

        // 4. If a desktop metapackage would be removed -> Refused!
        let mut bad_de_sim = full_sim.clone();
        bad_de_sim.removals.push(Removal {
            name: "plasma-desktop".to_owned(),
            version: Some("6.3-1".to_owned()),
            purge: false,
        });
        let refused_de =
            evaluate_safe_full_upgrade(&upgrade_sim, &bad_de_sim, &BTreeSet::new(), &[], &[]);
        assert!(
            matches!(refused_de, SafeFullUpgradeVerdict::Refused { .. }),
            "expected desktop refusal, got {refused_de:?}"
        );
    }
}
