//! RustGuard's judgement of held-back APT packages (D22, `docs/PROJECT_PLAN_2.0.md` §4.2).
//!
//! Strictly read-only on Debian package state: this module never runs `apt-mark` to alter holds,
//! never installs or removes packages, and never takes the dpkg/apt lock.
//!
//! For each kept-back package, [`judge_one`] combines:
//! 1. `apt-mark showhold` (a user hold wins immediately — RustGuard leaves it alone);
//! 2. `apt-cache policy <pkg>` (APT pins and phased rollout percentages);
//! 3. `apt-get -s -o Debug::NoLocking=1 install <pkg>` (what installing it would add, upgrade, or
//!    remove) plus best-effort `apt why-not <pkg>`;
//! 4. `dpkg-query` binary-to-source package mapping for upstream lookups;
//! 5. Debian's cached `transitions` and `excuses` feeds ([`crate::transitions`]);
//! 6. `apt-listbugs` release-critical bugs ([`crate::listbugs`]), when provided.
//!
//! RustGuard never guesses [`Verdict::CanInstallNow`] when `apt-mark showhold`, `apt-cache policy`,
//! or `apt-get -s install` failed, when any package would be removed or downgraded, or when an
//! active transition or RC bug applies.

use crate::apt::{self, AptCheck, ChangeKind, PackageName};
use crate::dpkg;
use crate::listbugs::BugsCheck;
use crate::listchanges::plain_text;
use crate::progress::Bug;
use crate::runner::{Cmd, CommandRunner};
use crate::transitions::{self, ExcuseInfo, FeedResult, TransitionInfo};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// `apt-cache` on Debian.
pub const APT_CACHE: &str = "/usr/bin/apt-cache";
/// `apt` on Debian (used only for best-effort read-only `apt why-not`).
pub const APT: &str = "/usr/bin/apt";
/// Time limit for local read-only `apt-cache policy` and `apt why-not` queries.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

const MAX_WHY_NOT_CHARS: usize = 400;

/// Parsed summary of `apt-cache policy <pkg>` (`LC_ALL=C`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyInfo {
    /// Package name as printed in the stanza header.
    pub package: String,
    /// Currently installed version (`None` when `(none)`).
    pub installed: Option<String>,
    /// Candidate version (`None` when `(none)`).
    pub candidate: Option<String>,
    /// Phased rollout percentage from `(phased N%)`, when present.
    pub phased_percent: Option<u8>,
    /// True when an APT pin (`Package pin:` or overridden/negative version priority) applies.
    pub pinned: bool,
    /// Effective pin priority, when known.
    pub pin_priority: Option<i32>,
}

/// `apt-cache policy <pkg>` with `LC_ALL=C`.
pub fn policy_cmd(pkg: &PackageName) -> Cmd {
    Cmd::parsed(APT_CACHE)
        .args(["policy", pkg.as_str()])
        .timeout(QUERY_TIMEOUT)
}

/// `apt why-not <pkg>` with `LC_ALL=C` (best-effort optional detail; apt 3+).
pub fn why_not_cmd(pkg: &PackageName) -> Cmd {
    Cmd::parsed(APT)
        .args(["why-not", pkg.as_str()])
        .timeout(QUERY_TIMEOUT)
}

/// Runs `apt-cache policy <pkg>` and parses it.
pub fn policy(runner: &dyn CommandRunner, pkg: &PackageName) -> Result<PolicyInfo, String> {
    let out = runner
        .run(&policy_cmd(pkg))
        .map_err(|e| format!("apt-cache could not run: {e}"))?;
    if out.timed_out {
        return Err("apt-cache policy timed out".into());
    }
    if !out.success() {
        return Err(crate::listchanges::failure_reason(
            "apt-cache",
            out.code,
            &out.stderr_text(),
        ));
    }
    parse_policy(&out.stdout_text())
}

/// Runs `apt why-not <pkg>` as best-effort diagnostic detail. Returns `None` if unavailable or
/// empty; never fails a judgement.
pub fn why_not(runner: &dyn CommandRunner, pkg: &PackageName) -> Option<String> {
    let out = runner.run(&why_not_cmd(pkg)).ok()?;
    if out.timed_out || !out.success() {
        return None;
    }
    let lines: Vec<String> = out
        .stdout_text()
        .lines()
        .map(|l| plain_text(l.trim(), MAX_WHY_NOT_CHARS))
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let joined = lines.join("; ");
    Some(plain_text(&joined, MAX_WHY_NOT_CHARS))
}

#[derive(Debug)]
struct VersionEntry {
    version: String,
    priority: i32,
    phased_percent: Option<u8>,
    origin_priorities: Vec<i32>,
}

/// Parses `apt-cache policy <pkg>` output (`LC_ALL=C`).
///
/// Handles `Installed:`, `Candidate:`, `Package pin:`, `(phased N%)`, and `Version table:`
/// priorities. Rejects empty or unrecognised output as `Err`.
pub fn parse_policy(text: &str) -> Result<PolicyInfo, String> {
    let mut package: Option<String> = None;
    let mut installed: Option<String> = None;
    let mut candidate: Option<String> = None;
    let mut saw_installed = false;
    let mut saw_candidate = false;
    let mut has_package_pin = false;
    let mut package_pin_val: Option<String> = None;
    let mut in_table = false;
    let mut versions: Vec<VersionEntry> = Vec::new();

    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if package.is_some() {
                // Only parse the first package stanza.
                break;
            }
            if let Some(name) = line.strip_suffix(':')
                && !name.is_empty()
                && !name.contains(char::is_whitespace)
            {
                package = Some(name.to_owned());
                continue;
            }
            return Err(format!("unexpected apt-cache policy header: {line:?}"));
        }

        if package.is_none() {
            return Err("apt-cache policy output had no package header".into());
        }

        let trimmed = line.trim_start();
        if !in_table {
            if let Some(v) = trimmed.strip_prefix("Installed:") {
                saw_installed = true;
                installed = parse_policy_version(v);
            } else if let Some(v) = trimmed.strip_prefix("Candidate:") {
                saw_candidate = true;
                candidate = parse_policy_version(v);
            } else if let Some(v) = trimmed.strip_prefix("Package pin:") {
                has_package_pin = true;
                let v = v.trim();
                if !v.is_empty() && v != "(not found)" {
                    package_pin_val = Some(v.to_owned());
                }
            } else if trimmed == "Version table:" {
                in_table = true;
            }
            continue;
        }

        // Inside `Version table:`
        // Version header lines look like:
        //   " *** 5.3-4 100"
        //   "     5.3-4+b1 500"
        //   "     256.6-1 500 (phased 20%)"
        // Origin lines are indented deeper (8 spaces):
        //   "        500 http://deb.debian.org/debian sid/main amd64 Packages"
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        if let Some(after_stars) = trimmed.strip_prefix("*** ") {
            if let Some(entry) = parse_version_header(after_stars) {
                versions.push(entry);
            }
        } else if indent >= 7 {
            if let Some(last) = versions.last_mut()
                && let Some(prio) = parse_origin_priority(trimmed)
            {
                last.origin_priorities.push(prio);
            }
        } else if let Some(entry) = parse_version_header(trimmed) {
            versions.push(entry);
        } else if let Some(last) = versions.last_mut()
            && let Some(prio) = parse_origin_priority(trimmed)
        {
            last.origin_priorities.push(prio);
        }
    }

    let package =
        package.ok_or_else(|| "apt-cache policy produced no package stanza".to_owned())?;
    if !saw_installed && !saw_candidate {
        return Err(format!(
            "apt-cache policy output for {package} lacked Installed/Candidate lines"
        ));
    }

    let phased_percent = candidate
        .as_deref()
        .and_then(|cand| {
            versions
                .iter()
                .find(|v| v.version == cand)
                .and_then(|v| v.phased_percent)
        })
        .or_else(|| versions.iter().find_map(|v| v.phased_percent));

    let (pinned, pin_priority) = detect_pin(
        has_package_pin,
        package_pin_val.as_deref(),
        installed.as_deref(),
        candidate.as_deref(),
        &versions,
    );

    Ok(PolicyInfo {
        package,
        installed,
        candidate,
        phased_percent,
        pinned,
        pin_priority,
    })
}

fn parse_policy_version(raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty() || v == "(none)" {
        None
    } else {
        Some(v.to_owned())
    }
}

fn parse_version_header(s: &str) -> Option<VersionEntry> {
    let mut parts = s.split_whitespace();
    let version = parts.next()?;
    let prio_str = parts.next()?;
    let priority: i32 = prio_str.parse().ok()?;
    let phased_percent = parse_phased_percent(s);
    Some(VersionEntry {
        version: version.to_owned(),
        priority,
        phased_percent,
        origin_priorities: Vec::new(),
    })
}

fn parse_phased_percent(s: &str) -> Option<u8> {
    let rest = s.split_once("(phased ")?.1;
    let digits = rest.split_once('%')?.0.trim();
    let pct: u8 = digits.parse().ok()?;
    (pct <= 100).then_some(pct)
}

fn parse_origin_priority(trimmed: &str) -> Option<i32> {
    let (first, rest) = trimmed.split_once(char::is_whitespace)?;
    if rest.trim().is_empty() {
        return None;
    }
    first.parse().ok()
}

fn detect_pin(
    has_package_pin: bool,
    package_pin_val: Option<&str>,
    installed: Option<&str>,
    candidate: Option<&str>,
    versions: &[VersionEntry],
) -> (bool, Option<i32>) {
    let overridden = versions.iter().find(|v| {
        v.priority < 0
            || v.origin_priorities
                .iter()
                .copied()
                .max()
                .is_some_and(|max_o| max_o != v.priority)
    });

    if has_package_pin {
        let prio = package_pin_val
            .and_then(|pv| versions.iter().find(|v| v.version == pv))
            .map(|v| v.priority)
            .or_else(|| overridden.map(|v| v.priority))
            .or_else(|| {
                candidate
                    .or(installed)
                    .and_then(|cv| versions.iter().find(|v| v.version == cv))
                    .map(|v| v.priority)
            });
        return (true, prio);
    }

    if let Some(v) = overridden {
        return (true, Some(v.priority));
    }

    (false, None)
}

/// RustGuard's verdict for one kept-back package (plan §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Held by the user (`apt-mark hold`); RustGuard leaves it alone.
    HeldByUser,
    /// Held back by an APT pin (`/etc/apt/preferences`).
    Pinned {
        /// Effective pin priority, when known.
        priority: Option<i32>,
    },
    /// Deferred by APT's phased rollout; will arrive on its own.
    Phased {
        /// Rollout percentage (`0..100`), when reported by `apt-cache policy`.
        percent: Option<u8>,
    },
    /// Tied to an ongoing Debian transition.
    Transition {
        /// Transition identifier from Debian's release tracker.
        transition: String,
        /// Number of source packages affected by the transition.
        affected: usize,
        /// Packages that installing this package now would remove.
        removes: Vec<String>,
    },
    /// Candidate version has release-critical bug(s) from `apt-listbugs`.
    RcBug {
        /// Matching release-critical bugs.
        bugs: Vec<Bug>,
    },
    /// Installing this package now would remove other package(s).
    WouldRemove {
        /// Packages that would be removed.
        removes: Vec<String>,
    },
    /// Installing this package adds/upgrades packages without removing anything.
    CanInstallNow {
        /// New packages that would be installed.
        adds: Vec<String>,
        /// Packages that would be upgraded.
        upgrades: Vec<String>,
        /// Command shown to the user (`sudo apt install <pkg>`).
        command: String,
    },
    /// A required check failed, so RustGuard refuses to guess.
    CouldNotCheck {
        /// Plain-text explanation of what could not be checked.
        reason: String,
    },
}

/// Complete judgement for one kept-back package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    /// Binary package name that was kept back.
    pub package: String,
    /// Source package name from `dpkg`, when known.
    pub source: Option<String>,
    /// RustGuard's verdict.
    pub verdict: Verdict,
    /// True when any upstream feed (`transitions`, `excuses`, or provided `listbugs`) could not
    /// be checked.
    pub feed_unchecked: bool,
    /// Candidate upload age in sid (days) from Britney excuses, when known.
    pub age_days: Option<u32>,
    /// Best-effort `apt why-not <pkg>` diagnostic detail, when available.
    pub why_not: Option<String>,
}

/// Shared whole-system inputs for [`judge_one`] and [`judge_all`].
///
/// The caller gathers `apt-mark showhold`, `dpkg-query -W`, the cached `transitions` and
/// `excuses` feeds, and optionally `apt-listbugs` once, then judges every kept-back package
/// without repeating those calls.
#[derive(Debug)]
pub struct JudgeInputs<'a> {
    /// Held packages from `apt::held` (`apt-mark showhold`), or `Err` when that check failed.
    pub held_by_user: Result<BTreeSet<String>, String>,
    /// Binary-to-source package map (see [`source_map`]).
    pub binary_to_source: BTreeMap<String, String>,
    /// Debian active transitions feed ([`transitions::fetch_transitions`]).
    pub transitions: &'a FeedResult<Vec<TransitionInfo>>,
    /// Debian Britney excuses feed ([`transitions::fetch_excuses`]).
    pub excuses: &'a FeedResult<BTreeMap<String, ExcuseInfo>>,
    /// Packages already listed under "deferred due to phasing" in `apt-get -s upgrade`.
    pub phased_packages: BTreeSet<String>,
    /// Optional `apt-listbugs` check result for the candidate versions.
    pub listbugs: Option<&'a BugsCheck>,
}

/// Builds a binary-package-name -> source-package-name map from [`dpkg::installed`].
pub fn source_map(packages: &[dpkg::Package]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for p in packages {
        if p.name.is_empty() {
            continue;
        }
        let src = if p.source.is_empty() {
            &p.name
        } else {
            &p.source
        };
        if p.is_installed() || !map.contains_key(&p.name) {
            map.insert(p.name.clone(), src.clone());
        }
    }
    map
}

/// Runs a single batch `apt-listbugs` check for the candidate versions present in `policies`.
pub fn check_listbugs_for_policies(
    runner: &dyn CommandRunner,
    policies: &[PolicyInfo],
) -> BugsCheck {
    let pairs: Vec<(String, String)> = policies
        .iter()
        .filter_map(|p| Some((p.package.clone(), p.candidate.clone()?)))
        .collect();
    crate::listbugs::check(runner, &pairs)
}

/// Judges every package in `packages` in order.
pub fn judge_all(
    runner: &dyn CommandRunner,
    packages: &[String],
    inputs: &JudgeInputs<'_>,
) -> Vec<Judgement> {
    packages
        .iter()
        .map(|pkg| judge_one(runner, pkg, inputs))
        .collect()
}

/// Judges a single kept-back package using local read-only APT queries and `inputs`.
pub fn judge_one(runner: &dyn CommandRunner, package: &str, inputs: &JudgeInputs<'_>) -> Judgement {
    let bare = strip_arch(package);
    let source = inputs
        .binary_to_source
        .get(package)
        .or_else(|| inputs.binary_to_source.get(bare))
        .cloned();
    let lookup_source = source.as_deref().unwrap_or(bare);

    let feed_unchecked = inputs.transitions.is_unavailable()
        || inputs.excuses.is_unavailable()
        || matches!(inputs.listbugs, Some(BugsCheck::Failed(_)));

    let age_days = inputs
        .excuses
        .value()
        .and_then(|map| map.get(lookup_source).or_else(|| map.get(bare)))
        .and_then(|e| e.age_days);

    let make = |verdict: Verdict, why: Option<String>| Judgement {
        package: package.to_owned(),
        source: source.clone(),
        verdict,
        feed_unchecked,
        age_days,
        why_not: why,
    };

    let Some(pkg_name) = PackageName::new(package) else {
        return make(
            Verdict::CouldNotCheck {
                reason: format!("invalid Debian package name: {package:?}"),
            },
            None,
        );
    };

    // 1. User hold (`apt-mark showhold`) wins immediately — RustGuard leaves it alone.
    match &inputs.held_by_user {
        Ok(held) if held.contains(package) || held.contains(bare) => {
            return make(Verdict::HeldByUser, None);
        }
        Ok(_) => {}
        Err(reason) => {
            return make(
                Verdict::CouldNotCheck {
                    reason: reason.clone(),
                },
                None,
            );
        }
    }

    // 2. Local APT policy (`apt-cache policy`): pin or phased rollout.
    let pol = match policy(runner, &pkg_name) {
        Ok(p) => p,
        Err(reason) => return make(Verdict::CouldNotCheck { reason }, None),
    };
    if pol.pinned {
        return make(
            Verdict::Pinned {
                priority: pol.pin_priority,
            },
            None,
        );
    }
    if pol.phased_percent.is_some_and(|p| p < 100)
        || inputs.phased_packages.contains(package)
        || inputs.phased_packages.contains(bare)
    {
        return make(
            Verdict::Phased {
                percent: pol.phased_percent,
            },
            None,
        );
    }

    // 3. Simulate `apt-get -s -o Debug::NoLocking=1 install <pkg>` + best-effort `apt why-not`.
    let why = why_not(runner, &pkg_name);
    let sim = match apt::simulate(runner, &apt::Action::Install(vec![pkg_name.clone()])) {
        AptCheck::Ok(s) => s,
        AptCheck::Failed(reason) | AptCheck::Unknown(reason) => {
            return make(Verdict::CouldNotCheck { reason }, why);
        }
    };

    // Belt-and-suspenders: if apt itself reports a held package would change, leave it alone.
    if sim
        .held_changed
        .iter()
        .any(|h| h == package || strip_arch(h) == bare)
    {
        return make(Verdict::HeldByUser, why);
    }

    let mut removes: Vec<String> = sim.removals.iter().map(|r| r.name.clone()).collect();
    removes.sort();
    removes.dedup();

    // 4. Active Debian transitions (checked for both the package's source and any removed package's
    //    source so library transitions causing removals are identified accurately).
    if let Some(trans) = match_transition(inputs, lookup_source, &removes) {
        return make(
            Verdict::Transition {
                transition: trans.name.clone(),
                affected: trans.affected,
                removes,
            },
            why,
        );
    }

    // 5. Release-critical bugs for the candidate version (when provided).
    if let Some(BugsCheck::Ok(all_bugs)) = inputs.listbugs {
        let matching: Vec<Bug> = all_bugs
            .iter()
            .filter(|b| {
                let bp = strip_arch(&b.package);
                bp == bare || bp == lookup_source
            })
            .cloned()
            .collect();
        if !matching.is_empty() {
            return make(Verdict::RcBug { bugs: matching }, why);
        }
    }

    // 6. Removals without a matched transition: never guess CanInstallNow. When the transitions
    //    feed was unavailable, `feed_unchecked == true` signals that a transition was not ruled
    //    out.
    if !removes.is_empty() {
        return make(Verdict::WouldRemove { removes }, why);
    }

    // 7. Never guess CanInstallNow on downgrades or a no-op simulation.
    if sim
        .changes
        .iter()
        .any(|c| c.kind() == ChangeKind::Downgrade)
    {
        return make(
            Verdict::CouldNotCheck {
                reason: "installing this package would downgrade another package".into(),
            },
            why,
        );
    }

    let adds: Vec<String> = sim.new_packages().map(|c| c.name.clone()).collect();
    let upgrades: Vec<String> = sim.upgrades().map(|c| c.name.clone()).collect();

    if adds.is_empty() && upgrades.is_empty() {
        return make(
            Verdict::CouldNotCheck {
                reason: "simulation would neither install nor upgrade any package".into(),
            },
            why,
        );
    }

    make(
        Verdict::CanInstallNow {
            adds,
            upgrades,
            command: format!("sudo apt install {}", pkg_name.as_str()),
        },
        why,
    )
}

fn strip_arch(pkg: &str) -> &str {
    pkg.split_once(':').map_or(pkg, |(name, _)| name)
}

fn match_transition<'a>(
    inputs: &'a JudgeInputs<'a>,
    source: &str,
    removes: &[String],
) -> Option<&'a TransitionInfo> {
    let list = inputs.transitions.value()?;
    if let Some(hit) = transitions::find_for_source(list, source)
        .into_iter()
        .next()
    {
        return Some(hit);
    }
    let mut best: Option<&TransitionInfo> = None;
    for rem in removes {
        let rem_bare = strip_arch(rem);
        let rem_src = inputs
            .binary_to_source
            .get(rem)
            .or_else(|| inputs.binary_to_source.get(rem_bare))
            .map(String::as_str)
            .unwrap_or(rem_bare);
        if let Some(hit) = transitions::find_for_source(list, rem_src)
            .into_iter()
            .next()
        {
            best = match best {
                Some(cur) if (cur.affected, &hit.name) >= (hit.affected, &cur.name) => Some(cur),
                _ => Some(hit),
            };
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::FakeRunner;
    use crate::testkit::fixtures::{Fixture, SID_CONTAINER_HELD};

    fn fixture_ok(stdout: &str) -> Fixture {
        Fixture {
            id: "synthetic".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            code: 0,
        }
    }

    fn fixture_err(code: i32, stderr: &str) -> Fixture {
        Fixture {
            id: "synthetic-err".into(),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    fn empty_feeds() -> (
        FeedResult<Vec<TransitionInfo>>,
        FeedResult<BTreeMap<String, ExcuseInfo>>,
    ) {
        (
            FeedResult::Fresh(Vec::new()),
            FeedResult::Fresh(BTreeMap::new()),
        )
    }

    fn plain_policy(pkg: &str, old: &str, new: &str) -> String {
        format!(
            "\
{pkg}:
  Installed: {old}
  Candidate: {new}
  Version table:
     {new} 500
        500 http://deb.debian.org/debian sid/main amd64 Packages
 *** {old} 100
        100 /var/lib/dpkg/status
"
        )
    }

    #[test]
    fn parses_real_sid_container_policy_and_why_not_fixtures() {
        let bash_f = Fixture::load(SID_CONTAINER_HELD, "kept_policy_bash").expect("bash policy");
        let bash = parse_policy(&bash_f.stdout_text()).expect("parse bash");
        assert_eq!(
            bash,
            PolicyInfo {
                package: "bash".into(),
                installed: Some("5.3-4".into()),
                candidate: Some("5.3-4+b1".into()),
                phased_percent: None,
                pinned: false,
                pin_priority: None,
            }
        );

        let sysd_f = Fixture::load(SID_CONTAINER_HELD, "kept_policy_libsystemd0")
            .expect("libsystemd0 policy");
        let sysd = parse_policy(&sysd_f.stdout_text()).expect("parse libsystemd0");
        assert_eq!(
            sysd,
            PolicyInfo {
                package: "libsystemd0".into(),
                installed: Some("262.1-1".into()),
                candidate: Some("262.2-1".into()),
                phased_percent: None,
                pinned: false,
                pin_priority: None,
            }
        );

        let fake = FakeRunner::new().on(
            &["apt", "why-not", "bash"],
            Fixture::load(SID_CONTAINER_HELD, "kept_why_not_bash").expect("why-not"),
        );
        assert_eq!(
            why_not(&fake, &PackageName::new("bash").expect("pkg")).as_deref(),
            Some("bash:amd64 is actually marked for install")
        );
    }

    #[test]
    fn parse_policy_handles_pins_phasing_and_rejects_garbage() {
        let pinned_text = "\
firefox:
  Installed: 128.0-1
  Candidate: 128.0-1
  Package pin: 128.0-1
  Version table:
     130.0-1 500
        500 http://deb.debian.org/debian sid/main amd64 Packages
 *** 128.0-1 1001
        100 /var/lib/dpkg/status
";
        let p = parse_policy(pinned_text).expect("pinned");
        assert!(p.pinned);
        assert_eq!(p.pin_priority, Some(1001));
        assert_eq!(p.phased_percent, None);

        let neg_pin = "\
mesa-vulkan-drivers:
  Installed: 24.2-1
  Candidate: 24.2-1
  Version table:
     24.3-1 -1
        500 http://deb.debian.org/debian sid/main amd64 Packages
 *** 24.2-1 100
        100 /var/lib/dpkg/status
";
        let np = parse_policy(neg_pin).expect("neg pin");
        assert!(np.pinned);
        assert_eq!(np.pin_priority, Some(-1));

        let phased_text = "\
systemd:
  Installed: 256.5-1
  Candidate: 256.6-1
  Version table:
     256.6-1 500 (phased 20%)
        500 http://deb.debian.org/debian sid/main amd64 Packages
 *** 256.5-1 100
        100 /var/lib/dpkg/status
";
        let ph = parse_policy(phased_text).expect("phased");
        assert!(!ph.pinned);
        assert_eq!(ph.phased_percent, Some(20));

        assert!(parse_policy("").is_err());
        assert!(parse_policy("N: Unable to locate package nope\n").is_err());
    }

    #[test]
    fn real_sid_container_held_fixture_judges_both_as_held_by_user_with_source_mapping() {
        let fake = FakeRunner::from_capture(SID_CONTAINER_HELD).expect("held capture");
        let sim = match apt::simulate(&fake, &apt::Action::Upgrade) {
            AptCheck::Ok(s) => s,
            other => panic!("unexpected sim: {other:?}"),
        };
        assert_eq!(sim.kept_back, ["bash", "libsystemd0"]);

        let held_set: BTreeSet<String> = apt::held(&fake).expect("showhold").into_iter().collect();
        let dpkg_pkgs = dpkg::installed(&fake).expect("dpkg");
        let src_map = source_map(&dpkg_pkgs);
        assert_eq!(
            src_map.get("libsystemd0").map(String::as_str),
            Some("systemd")
        );
        assert_eq!(src_map.get("bash").map(String::as_str), Some("bash"));

        let (transitions, excuses) = empty_feeds();
        let inputs = JudgeInputs {
            held_by_user: Ok(held_set),
            binary_to_source: src_map,
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: sim.phased.iter().cloned().collect(),
            listbugs: None,
        };

        let results = judge_all(&fake, &sim.kept_back, &inputs);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].package, "bash");
        assert_eq!(results[0].source.as_deref(), Some("bash"));
        assert_eq!(results[0].verdict, Verdict::HeldByUser);
        assert!(!results[0].feed_unchecked);

        assert_eq!(results[1].package, "libsystemd0");
        assert_eq!(results[1].source.as_deref(), Some("systemd"));
        assert_eq!(results[1].verdict, Verdict::HeldByUser);
        // User hold short-circuited before apt-cache policy.
        assert_eq!(fake.calls_to("apt-cache").len(), 0);
    }

    #[test]
    fn belt_and_suspenders_catches_held_changed_from_real_sim_fixture() {
        let fake = FakeRunner::from_capture(SID_CONTAINER_HELD)
            .expect("held capture")
            .on(
                &["apt-cache", "policy", "libsystemd0"],
                Fixture::load(SID_CONTAINER_HELD, "kept_policy_libsystemd0").expect("policy"),
            )
            .on(
                &["apt", "why-not", "libsystemd0"],
                Fixture::load(SID_CONTAINER_HELD, "kept_why_not_libsystemd0").expect("why-not"),
            );
        let (transitions, excuses) = empty_feeds();
        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::from([("libsystemd0".into(), "systemd".into())]),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: None,
        };
        let j = judge_one(&fake, "libsystemd0", &inputs);
        assert_eq!(j.verdict, Verdict::HeldByUser);
        assert_eq!(j.source.as_deref(), Some("systemd"));
        assert_eq!(
            j.why_not.as_deref(),
            Some("libsystemd0:amd64 is actually marked for install")
        );
    }

    #[test]
    fn verdict_pinned_and_phased() {
        let pinned_out = "\
firefox:
  Installed: 128.0-1
  Candidate: 128.0-1
  Package pin: 128.0-1
  Version table:
     130.0-1 500
        500 http://deb.debian.org/debian sid/main amd64 Packages
 *** 128.0-1 1001
        100 /var/lib/dpkg/status
";
        let phased_out = "\
systemd:
  Installed: 256.5-1
  Candidate: 256.6-1
  Version table:
     256.6-1 500 (phased 35%)
        500 http://deb.debian.org/debian sid/main amd64 Packages
 *** 256.5-1 100
        100 /var/lib/dpkg/status
";
        let fake = FakeRunner::new()
            .on(&["apt-cache", "policy", "firefox"], fixture_ok(pinned_out))
            .on(&["apt-cache", "policy", "systemd"], fixture_ok(phased_out));
        let (transitions, excuses) = empty_feeds();
        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::new(),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: None,
        };

        let j_pin = judge_one(&fake, "firefox", &inputs);
        assert_eq!(
            j_pin.verdict,
            Verdict::Pinned {
                priority: Some(1001)
            }
        );
        let j_phased = judge_one(&fake, "systemd", &inputs);
        assert_eq!(j_phased.verdict, Verdict::Phased { percent: Some(35) });
    }

    #[test]
    fn verdict_transition_uses_binary_to_source_and_reports_age_days() {
        let sim_out = "\
The following packages will be REMOVED:
  gimp
The following packages will be upgraded:
  libgimp3
1 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.
Remv gimp [3.0.0-1]
Inst libgimp3 [3.0.0-1] (3.0.2-1 Debian:unstable [amd64])
";
        let fake = FakeRunner::new()
            .on(
                &["apt-cache", "policy", "libgimp3"],
                fixture_ok(&plain_policy("libgimp3", "3.0.0-1", "3.0.2-1")),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "install",
                    "libgimp3",
                ],
                fixture_ok(sim_out),
            );

        let transitions = FeedResult::Cached(vec![TransitionInfo {
            name: "libbabl-0.2".into(),
            affected: 41,
            packages: BTreeSet::from(["gimp".into(), "gegl".into()]),
        }]);
        let excuses = FeedResult::Cached(BTreeMap::from([(
            "gimp".into(),
            ExcuseInfo {
                source: "gimp".into(),
                age_days: Some(3),
                new_version: Some("3.0.2-1".into()),
                policy_blocked: true,
                reasons: vec!["Too young, only 3 of 5 days old".into()],
            },
        )]));

        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::from([("libgimp3".into(), "gimp".into())]),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: None,
        };

        let j = judge_one(&fake, "libgimp3", &inputs);
        assert_eq!(j.source.as_deref(), Some("gimp"));
        assert_eq!(j.age_days, Some(3));
        assert!(!j.feed_unchecked);
        assert_eq!(
            j.verdict,
            Verdict::Transition {
                transition: "libbabl-0.2".into(),
                affected: 41,
                removes: vec!["gimp".into()],
            }
        );
    }

    #[test]
    fn verdict_rc_bug_blocks_install_even_without_removals() {
        let sim_out = "\
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst rspamd [4.1.4-1] (4.1.5-1 Debian:unstable [amd64])
";
        let fake = FakeRunner::new()
            .on(
                &["apt-cache", "policy", "rspamd"],
                fixture_ok(&plain_policy("rspamd", "4.1.4-1", "4.1.5-1")),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "install",
                    "rspamd",
                ],
                fixture_ok(sim_out),
            );

        let bug = Bug {
            package: "rspamd".into(),
            number: 1040043,
            title: "rspamd on aarch64 produces segfaults".into(),
        };
        let bugs_check = BugsCheck::Ok(vec![bug.clone()]);
        let (transitions, excuses) = empty_feeds();
        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::from([("rspamd".into(), "rspamd".into())]),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: Some(&bugs_check),
        };

        let j = judge_one(&fake, "rspamd", &inputs);
        assert_eq!(j.verdict, Verdict::RcBug { bugs: vec![bug] });
    }

    #[test]
    fn verdict_would_remove_marks_feed_unchecked_when_transitions_unavailable() {
        let sim_out = "\
The following packages will be REMOVED:
  foo-plugin
1 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.
Remv foo-plugin [1.0-1]
Inst libfoo2 [1.0-1] (2.0-1 Debian:unstable [amd64])
";
        let fake = FakeRunner::new()
            .on(
                &["apt-cache", "policy", "libfoo2"],
                fixture_ok(&plain_policy("libfoo2", "1.0-1", "2.0-1")),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "install",
                    "libfoo2",
                ],
                fixture_ok(sim_out),
            );

        let transitions: FeedResult<Vec<TransitionInfo>> =
            FeedResult::Unavailable("curl: network unreachable".into());
        let excuses: FeedResult<BTreeMap<String, ExcuseInfo>> =
            FeedResult::Unavailable("curl: network unreachable".into());
        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::from([("libfoo2".into(), "foo".into())]),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: None,
        };

        let j = judge_one(&fake, "libfoo2", &inputs);
        assert!(j.feed_unchecked);
        assert_eq!(
            j.verdict,
            Verdict::WouldRemove {
                removes: vec!["foo-plugin".into()]
            }
        );
    }

    #[test]
    fn verdict_can_install_now_adds_new_deps_without_removals() {
        let sim_out = "\
1 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.
Inst libspirv-new (1.0-1 Debian:unstable [amd64])
Inst libllvm20 (20.1-1 Debian:unstable [amd64])
Inst mesa-vulkan-drivers [24.2-1] (24.3-1 Debian:unstable [amd64])
";
        let fake = FakeRunner::new()
            .on(
                &["apt-cache", "policy", "mesa-vulkan-drivers"],
                fixture_ok(&plain_policy("mesa-vulkan-drivers", "24.2-1", "24.3-1")),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "install",
                    "mesa-vulkan-drivers",
                ],
                fixture_ok(sim_out),
            );

        let (transitions, excuses) = empty_feeds();
        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::from([("mesa-vulkan-drivers".into(), "mesa".into())]),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: None,
        };

        let j = judge_one(&fake, "mesa-vulkan-drivers", &inputs);
        assert!(!j.feed_unchecked);
        assert_eq!(
            j.verdict,
            Verdict::CanInstallNow {
                adds: vec!["libspirv-new".into(), "libllvm20".into()],
                upgrades: vec!["mesa-vulkan-drivers".into()],
                command: "sudo apt install mesa-vulkan-drivers".into(),
            }
        );
    }

    #[test]
    fn could_not_check_on_policy_sim_hold_or_invalid_name_errors() {
        let (transitions, excuses) = empty_feeds();

        // 1. Invalid package name.
        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::new(),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: None,
        };
        let empty_runner = FakeRunner::new();
        assert!(matches!(
            judge_one(&empty_runner, "--evil", &inputs).verdict,
            Verdict::CouldNotCheck { .. }
        ));

        // 2. `apt-mark showhold` failed -> never guess CanInstallNow.
        let failed_hold = JudgeInputs {
            held_by_user: Err("apt-mark showhold failed".into()),
            binary_to_source: BTreeMap::new(),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: None,
        };
        assert!(matches!(
            judge_one(&empty_runner, "bash", &failed_hold).verdict,
            Verdict::CouldNotCheck { reason } if reason.contains("apt-mark")
        ));

        // 3. `apt-cache policy` failed.
        let bad_policy = FakeRunner::new().on(
            &["apt-cache", "policy", "bash"],
            fixture_err(100, "E: policy failed"),
        );
        assert!(matches!(
            judge_one(&bad_policy, "bash", &inputs).verdict,
            Verdict::CouldNotCheck { .. }
        ));

        // 4. `apt-get -s install` failed.
        let bad_sim = FakeRunner::new()
            .on(
                &["apt-cache", "policy", "bash"],
                fixture_ok(&plain_policy("bash", "5.3-4", "5.3-5")),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "install",
                    "bash",
                ],
                fixture_err(100, "E: Broken packages"),
            );
        assert!(matches!(
            judge_one(&bad_sim, "bash", &inputs).verdict,
            Verdict::CouldNotCheck { reason } if reason.contains("Broken packages")
        ));

        // 5. Downgrade or no-op simulation never guesses CanInstallNow.
        let downgrade_sim = FakeRunner::new()
            .on(
                &["apt-cache", "policy", "foo"],
                fixture_ok(&plain_policy("foo", "2.0-1", "1.0-1")),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "install",
                    "foo",
                ],
                fixture_ok(
                    "0 upgraded, 0 newly installed, 1 downgraded, 0 to remove and 0 not upgraded.\n\
                     Inst foo [2.0-1] (1.0-1 Debian:unstable [amd64])\n",
                ),
            );
        assert!(matches!(
            judge_one(&downgrade_sim, "foo", &inputs).verdict,
            Verdict::CouldNotCheck { reason } if reason.contains("downgrade")
        ));

        let noop_sim = FakeRunner::new()
            .on(
                &["apt-cache", "policy", "foo"],
                fixture_ok(&plain_policy("foo", "1.0-1", "1.0-1")),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "install",
                    "foo",
                ],
                fixture_ok("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"),
            );
        assert!(matches!(
            judge_one(&noop_sim, "foo", &inputs).verdict,
            Verdict::CouldNotCheck { .. }
        ));
    }

    #[test]
    fn active_transition_without_removals_and_failed_listbugs_are_handled_safely() {
        let sim_out = "\
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst libfoo2 [1.0-1] (2.0-1 Debian:unstable [amd64])
";
        let fake = FakeRunner::new()
            .on(
                &["apt-cache", "policy", "libfoo2"],
                fixture_ok(&plain_policy("libfoo2", "1.0-1", "2.0-1")),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "install",
                    "libfoo2",
                ],
                fixture_ok(sim_out),
            );

        let transitions = FeedResult::Fresh(vec![TransitionInfo {
            name: "foo-abi".into(),
            affected: 12,
            packages: BTreeSet::from(["foo".into()]),
        }]);
        let excuses = FeedResult::Fresh(BTreeMap::new());
        let failed_bugs = BugsCheck::Failed("offline".into());

        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::from([("libfoo2".into(), "foo".into())]),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::new(),
            listbugs: Some(&failed_bugs),
        };

        let j = judge_one(&fake, "libfoo2", &inputs);
        assert!(j.feed_unchecked);
        assert_eq!(
            j.verdict,
            Verdict::Transition {
                transition: "foo-abi".into(),
                affected: 12,
                removes: Vec::new(),
            }
        );
    }

    #[test]
    fn phased_from_upgrade_sim_and_source_level_rc_bug() {
        let fake = FakeRunner::new().on(
            &["apt-cache", "policy", "libc6:i386"],
            fixture_ok(&plain_policy("libc6:i386", "2.42-1", "2.43-1")),
        );
        let (transitions, excuses) = empty_feeds();
        let inputs = JudgeInputs {
            held_by_user: Ok(BTreeSet::new()),
            binary_to_source: BTreeMap::from([("libc6".into(), "glibc".into())]),
            transitions: &transitions,
            excuses: &excuses,
            phased_packages: BTreeSet::from(["libc6:i386".into()]),
            listbugs: None,
        };
        let j = judge_one(&fake, "libc6:i386", &inputs);
        assert_eq!(j.source.as_deref(), Some("glibc"));
        assert_eq!(j.verdict, Verdict::Phased { percent: None });
    }
}
