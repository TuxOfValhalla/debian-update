//! What the window shows, read once and only read (no root, nothing that changes the system, no
//! network): the apt plan from `debian_update_core::apt` ([`Simulation`]) as the core's
//! [`Plan`] rows, `dpkg --audit`, the Flatpak updates, free space and a few facts.
//!
//! The data goes through the core's own functions and its [`CommandRunner`] seam, so this is the
//! same code path a real machine takes later. In this skeleton (D84, spike S1) the runner is
//! [`FixtureRunner`]: it answers from the Debian sid capture of 2026-11-21
//! (`tests/fixtures/debian/sid-container-20261121`, built in), so the window shows the same plan
//! on Arch, in the container and in the tests. The tests check that it gives exactly what the
//! core's test kit (`FakeRunner::from_capture`) gives for the same set.

use debian_update_core::apt::{Action, AptCheck, Change, Simulation, Summary};
use debian_update_core::dpkg::{self, Audit};
use debian_update_core::flatpak::{self, FlatpakCheck};
use debian_update_core::plan::{self, SafeFullUpgradeVerdict};
use debian_update_core::progress::{Part, Plan, PlanRow};
use debian_update_core::runner::{Cmd, CommandRunner, Output};
use debian_update_core::snap::{self, SnapCheck};
use debian_update_core::status::{CheckState, StatusView};
use debian_update_core::statusfile;
use debian_update_core::sysroot::SysRoot;
use std::collections::BTreeSet;
use std::io;
use std::time::UNIX_EPOCH;

/// Maximum age (seconds) of a cached `status.json` for which GUI startup skips running a live
/// APT/Flatpak update refresh (1 hour).
pub const STARTUP_REFRESH_TTL_SECS: u64 = 3600;

/// The capture the skeleton shows (the set's name).
pub const FIXTURE_SET: &str = "sid-container-20261121";

/// One captured command: stdout and the exit code (`.rc`).
struct Captured {
    stdout: &'static [u8],
    rc: &'static [u8],
}

const SIM_UPGRADE: Captured = Captured {
    stdout: concat!(
        "NOTE: This is only a simulation!\n",
        "      apt-get needs root privileges for real execution.\n",
        "      Keep also in mind that locking is deactivated,\n",
        "      so don't depend on the relevance to the real current situation!\n",
        "Reading package lists...\n",
        "Building dependency tree...\n",
        "Reading state information...\n",
        "Calculating upgrade...\n",
        "The following packages will be upgraded:\n",
        "  bash dash libcap2 liblz4-1 libsystemd0 libudev1 sysvinit-utils\n",
        "7 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
        "Inst bash [5.3-4] (5.3-4+b1 Debian:unstable [amd64])\n",
        "Conf bash (5.3-4+b1 Debian:unstable [amd64])\n",
        "Inst dash [0.5.12-12] (0.5.12-13 Debian:unstable [amd64])\n",
        "Conf dash (0.5.12-13 Debian:unstable [amd64])\n",
        "Inst sysvinit-utils [3.18-1] (3.18-2 Debian:unstable [amd64])\n",
        "Conf sysvinit-utils (3.18-2 Debian:unstable [amd64])\n",
        "Inst libcap2 [1:2.78-1+b1] (1:2.78-1+b2 Debian:unstable [amd64])\n",
        "Conf libcap2 (1:2.78-1+b2 Debian:unstable [amd64])\n",
        "Inst liblz4-1 [1.10.0-10] (1.11.1-2 Debian:unstable [amd64])\n",
        "Conf liblz4-1 (1.11.1-2 Debian:unstable [amd64])\n",
        "Inst libsystemd0 [262.1-1] (262.2-1 Debian:unstable [amd64])\n",
        "Conf libsystemd0 (262.2-1 Debian:unstable [amd64])\n",
        "Inst libudev1 [262.1-1] (262.2-1 Debian:unstable [amd64])\n",
        "Conf libudev1 (262.2-1 Debian:unstable [amd64])\n",
    )
    .as_bytes(),
    rc: b"0\n",
};
const DPKG_AUDIT: Captured = Captured {
    stdout: b"",
    rc: b"0\n",
};
const FLATPAK_UPDATES: Captured = Captured {
    stdout: b"",
    rc: b"127\n",
};
const OS_RELEASE: &[u8] = concat!(
    "PRETTY_NAME=\"Debian GNU/Linux forky/sid\"\n",
    "NAME=\"Debian GNU/Linux\"\n",
    "VERSION_CODENAME=forky\n",
    "ID=debian\n",
    "HOME_URL=\"https://www.debian.org/\"\n",
    "SUPPORT_URL=\"https://www.debian.org/support\"\n",
    "BUG_REPORT_URL=\"https://bugs.debian.org/\"\n",
)
.as_bytes();
const UNAME_R: &[u8] = b"7.3.5-zen1-1-zen\n";
const DF: &[u8] = concat!(
    "Filesystem        1B-blocks         Used    Available Use% Mounted on\n",
    "overlay        337977016320 145827274752 191204712448  44% /\n",
)
.as_bytes();

/// A [`CommandRunner`] that answers the three commands the model runs from the built-in
/// capture, and says "not installed" to anything else. It never starts a process.
pub struct FixtureRunner;

impl Captured {
    fn output(&self) -> io::Result<Output> {
        let rc: i32 = String::from_utf8_lossy(self.rc)
            .trim()
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad .rc"))?;
        if rc == 127 {
            return Err(io::Error::new(io::ErrorKind::NotFound, "not installed"));
        }
        Ok(Output {
            code: Some(rc),
            stdout: self.stdout.to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        })
    }
}

impl CommandRunner for FixtureRunner {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        let argv = cmd.argv();
        let program = argv
            .first()
            .and_then(|p| p.rsplit('/').next())
            .unwrap_or_default();
        let has = |a: &str| argv.iter().any(|x| x == a);
        match program {
            "apt-get" if has("-s") && has("upgrade") => SIM_UPGRADE.output(),
            "dpkg" if has("--audit") => DPKG_AUDIT.output(),
            "flatpak" if has("--updates") => FLATPAK_UPDATES.output(),
            _ => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "not in the capture",
            )),
        }
    }
}

/// Facts that come from files rather than commands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// `PRETTY_NAME` of `/etc/os-release`.
    pub system: Option<String>,
    /// Short Debian release label for the sidebar brand subtitle (e.g. `Debian Sid`,
    /// `Debian Forky`, `Debian 13 Trixie`). `None` falls back to `System updates`.
    pub brand_release: Option<String>,
    /// `uname -r`.
    pub kernel: Option<String>,
    /// Bytes free on `/`.
    pub free_root: Option<u64>,
}

impl Facts {
    /// The facts of the built-in capture.
    pub fn captured() -> Facts {
        let os_release = String::from_utf8_lossy(OS_RELEASE);
        Facts {
            system: pretty_name(&os_release),
            brand_release: debian_brand_release(&os_release, ""),
            kernel: Some(String::from_utf8_lossy(UNAME_R).trim().to_owned())
                .filter(|s| !s.is_empty()),
            free_root: free_on_root(&String::from_utf8_lossy(DF)),
        }
    }
}

/// Derives the concise Debian release subtitle for the sidebar header (`Debian Sid`,
/// `Debian Forky`, `Debian 13 Trixie`, etc.) by combining `/etc/os-release` with active Debian
/// APT suites so `sid` and `testing` (which both ship `forky/sid` in `os-release`) are told apart.
#[must_use]
pub fn debian_brand_release(os_release: &str, apt_sources: &str) -> Option<String> {
    let field = |key: &str| -> Option<String> {
        let prefix = format!("{key}=");
        os_release
            .lines()
            .find_map(|l| l.trim().strip_prefix(&prefix))
            .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_owned())
            .filter(|v| !v.is_empty())
    };
    let id = field("ID").unwrap_or_default().to_ascii_lowercase();
    let pretty = field("PRETTY_NAME").unwrap_or_default();
    if id != "debian" && !pretty.to_ascii_lowercase().contains("debian") {
        return None;
    }

    // Detect `sid` / `unstable` explicitly from Debian APT suites (works for both legacy
    // `sources.list` and Deb822 `.sources` files).
    let mut tracks_sid = false;
    let mut tracks_testing = false;
    let mut in_debian_stanza = false;
    for raw in apt_sources.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            in_debian_stanza = false;
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("uris:") {
            in_debian_stanza = rest.contains("debian.org/debian")
                || rest.contains("/debian/")
                || rest.ends_with("/debian");
        } else if let Some(rest) = lower.strip_prefix("suites:") {
            if in_debian_stanza {
                for tok in rest.split_whitespace() {
                    if tok == "sid" || tok == "unstable" {
                        tracks_sid = true;
                    } else if tok == "testing" {
                        tracks_testing = true;
                    }
                }
            }
        } else if lower.starts_with("deb ")
            && (lower.contains("debian.org/debian") || lower.contains("/debian "))
        {
            // Skip optional `[...]` options block before URI and suite token.
            let mut toks = lower.split_whitespace().skip(1).peekable();
            if toks.peek().is_some_and(|t| t.starts_with('[')) {
                for t in toks.by_ref() {
                    if t.ends_with(']') {
                        break;
                    }
                }
            }
            let _uri = toks.next();
            if let Some(suite) = toks.next() {
                if suite == "sid" || suite == "unstable" {
                    tracks_sid = true;
                } else if suite == "testing" {
                    tracks_testing = true;
                }
            }
        }
    }

    if tracks_sid {
        return Some("Debian Sid".to_owned());
    }

    let codename = field("VERSION_CODENAME").map(|c| capitalize_word(&c));
    let version_id = field("VERSION_ID");

    if let (Some(ver), Some(code)) = (version_id.as_deref(), codename.as_deref()) {
        return Some(format!("Debian {ver} {code}"));
    }
    if let Some(code) = codename {
        return Some(format!("Debian {code}"));
    }
    if tracks_testing {
        return Some("Debian Testing".to_owned());
    }
    if pretty.to_ascii_lowercase().contains("sid") {
        return Some("Debian Sid".to_owned());
    }
    version_id.map(|ver| format!("Debian {ver}"))
}

fn capitalize_word(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// `PRETTY_NAME="..."` of an os-release file.
pub fn pretty_name(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim().trim_matches('"').to_owned())
        .filter(|v| !v.is_empty())
}

/// The available bytes of the `/` row of `df -B1` (the plain format: file system, size, used,
/// available, use %, mount point).
pub fn free_on_root(text: &str) -> Option<u64> {
    text.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        match f.as_slice() {
            [_, _, _, avail, _, "/"] => avail.parse().ok(),
            _ => None,
        }
    })
}

/// Everything the three pages show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Model {
    /// The upgrade simulation, or why there is none.
    pub apt: Result<Simulation, String>,
    /// Cached kept-back package names from `status.json` available before a simulation finishes.
    pub cached_kept_back: Vec<String>,
    /// Selected APT upgrade mode (`Action::Upgrade` or RustGuard-verified `Action::FullUpgrade`).
    pub upgrade_action: Action,
    /// RustGuard verdict on whether held-back packages can be unlocked safely via `full-upgrade`.
    pub safe_full_upgrade: SafeFullUpgradeVerdict,
    /// The plan rows, as the terminal shows them.
    pub plan: Plan,
    pub audit: Audit,
    pub flatpak: FlatpakCheck,
    pub snap: SnapCheck,
    pub facts: Facts,
}

/// The kernel image packages among the changes (`linux-image-6.17.8+deb14-amd64`, not the
/// `linux-image-amd64` meta package): the same rule as the terminal's plan.
fn kernels(sim: &Simulation) -> Vec<&str> {
    sim.changes
        .iter()
        .filter_map(|c| c.name.split(':').next()?.strip_prefix("linux-image-"))
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .collect()
}

/// The plan rows in the order of `docs/terminal-design.md` §2.2: APT, kernel, held, Flatpak, Snap.
pub fn plan_of(sim: Option<&Simulation>, flatpak: &FlatpakCheck, snap: &SnapCheck) -> Plan {
    let mut rows = Vec::new();
    let mut push = |part, count: usize, detail: Option<String>| {
        if count > 0 {
            rows.push(PlanRow {
                part,
                count,
                detail,
            });
        }
    };
    if let Some(sim) = sim {
        push(Part::Apt, sim.changes.len(), None);
        let k = kernels(sim);
        push(Part::Kernel, k.len(), k.last().map(|s| (*s).to_owned()));
        push(Part::Held, sim.kept_back.len(), None);
    }
    if let FlatpakCheck::Ok(refs) = flatpak {
        push(Part::Flatpak, refs.len(), None);
    }
    if let SnapCheck::Ok(snaps) | SnapCheck::Unverified(snaps) = snap {
        push(Part::Snap, snaps.len(), None);
    }
    Plan {
        rows,
        switched_off: Vec::new(),
    }
}

/// Result of deciding whether GUI startup can populate directly from a fresh cached `status.json`
/// or must run a live APT/Flatpak update refresh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupModelDecision {
    /// Initial [`Model`] shown immediately in Overview and Updates.
    pub model: Model,
    /// `true` when startup must run a live update check (`debian-update-check`, `apt-get`,
    /// `flatpak remote-ls --updates`, remote extras). `false` when the cached `status.json` is
    /// fresh (< 1 hour old) and `/var/lib/dpkg/status` has not changed since.
    pub needs_update_refresh: bool,
}

/// Returns `true` when a cached `status.json` [`StatusView`] is fresh enough to satisfy GUI
/// startup without running a live APT/Flatpak update check.
///
/// Cache reuse requires all of:
/// - `force_refresh` is `false` (manual Refresh and post-install refreshes always bypass the TTL),
/// - `view.state("apt") == CheckState::Ok` (failed, incomplete, or legacy v1 caches always refresh),
/// - `view.last_check_ts` is present (`> 0`), not in the future relative to `now_secs`, and
///   strictly younger than [`STARTUP_REFRESH_TTL_SECS`] (3600 seconds),
/// - `/var/lib/dpkg/status` has NOT been modified after `last_check_ts` (`mtime <= last_check_ts`).
pub fn is_status_cache_fresh(
    view: &StatusView,
    now_secs: u64,
    dpkg_status_mtime: Option<u64>,
    force_refresh: bool,
) -> bool {
    if force_refresh {
        return false;
    }
    if view.state("apt") != CheckState::Ok {
        return false;
    }
    let Some(last_check_ts) = view.last_check_ts.filter(|&ts| ts > 0) else {
        return false;
    };
    let Some(age) = now_secs.checked_sub(last_check_ts) else {
        return false;
    };
    if age >= STARTUP_REFRESH_TTL_SECS {
        return false;
    }
    if dpkg_status_mtime.is_some_and(|mtime| mtime > last_check_ts) {
        return false;
    }
    true
}

/// Reads the freshest available cached `status.json`.
///
/// On the real host (`root.base() == "/"`), checks both `$XDG_CACHE_HOME/debian-update/status.json`
/// and `/var/cache/debian-update/status.json`, preferring whichever has the newer `last_check_ts`
/// (breaking ties in favor of the user cache). Under an explicit test `SysRoot`, reads only
/// `<root>/var/cache/debian-update/status.json`.
pub fn read_cached_status(root: &SysRoot) -> Option<StatusView> {
    if root.base() == std::path::Path::new("/") {
        let user_view = debian_update_core::apt::user_status_path()
            .and_then(|p| statusfile::read(&p).ok());
        let sys_view = statusfile::read(&root.path("/var/cache/debian-update/status.json")).ok();
        match (user_view, sys_view) {
            (Some(u), Some(s)) => {
                if s.last_check_ts.unwrap_or(0) > u.last_check_ts.unwrap_or(0) {
                    Some(s)
                } else {
                    Some(u)
                }
            }
            (Some(u), None) => Some(u),
            (None, Some(s)) => Some(s),
            (None, None) => None,
        }
    } else {
        statusfile::read(&root.path("/var/cache/debian-update/status.json")).ok()
    }
}

/// Returns the modification time (seconds since `UNIX_EPOCH`) of `<root>/var/lib/dpkg/status`,
/// or `None` when the file is absent or unreadable.
pub fn dpkg_status_mtime_secs(root: &SysRoot) -> Option<u64> {
    std::fs::metadata(root.path("/var/lib/dpkg/status"))
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Evaluates cached `status.json` freshness under `root` at `now_secs` and returns both the
/// initial [`Model`] and whether startup should trigger a live update refresh.
pub fn resolve_startup_model(
    root: &SysRoot,
    facts: Facts,
    now_secs: u64,
    force_refresh: bool,
) -> StartupModelDecision {
    let dpkg_mtime = dpkg_status_mtime_secs(root);
    if let Some(view) = read_cached_status(root)
        && is_status_cache_fresh(&view, now_secs, dpkg_mtime, force_refresh)
    {
        return StartupModelDecision {
            model: Model::from_status_view(&view, facts),
            needs_update_refresh: false,
        };
    }
    StartupModelDecision {
        model: Model::from_cached_status(root, facts),
        needs_update_refresh: true,
    }
}

impl Model {
    /// Reads everything through `runner`, as the normal user. Nothing here changes the system.
    pub fn load(runner: &dyn CommandRunner, facts: Facts) -> Model {
        Self::load_with_lists(runner, facts, None)
    }

    /// Reads everything through `runner`, optionally using a persistent unprivileged user
    /// [`apt::AptListCache`] (while still comparing against live `/var/lib/dpkg/status`).
    pub fn load_with_lists(
        runner: &dyn CommandRunner,
        facts: Facts,
        lists_cache: Option<&debian_update_core::apt::AptListCache>,
    ) -> Model {
        let resolved = plan::resolve_dynamic_upgrade_plan_with_lists(runner, lists_cache);
        let apt = match resolved.apt {
            AptCheck::Ok(sim) => Ok(sim),
            AptCheck::Failed(e) | AptCheck::Unknown(e) => Err(e),
        };
        let flatpak = flatpak::updates(runner);
        let snap = snap::updates(runner);
        let plan = plan_of(apt.as_ref().ok(), &flatpak, &snap);
        Model {
            apt,
            cached_kept_back: Vec::new(),
            upgrade_action: resolved.action,
            safe_full_upgrade: resolved.verdict,
            plan,
            audit: dpkg::audit(runner),
            flatpak,
            snap,
            facts,
        }
    }

    /// Populates a complete read-only [`Model`] (with [`Simulation`], [`FlatpakCheck`], [`Plan`],
    /// and [`Audit`]) directly from a validated cached [`StatusView`], without invoking `apt-get`,
    /// `dpkg`, or `flatpak`.
    pub fn from_status_view(view: &StatusView, facts: Facts) -> Model {
        let mut changes = Vec::with_capacity(view.apt_updates.len().max(view.apt_upgrades.len()));
        let mut seen = BTreeSet::new();

        for u in &view.apt_upgrades {
            seen.insert(u.name.clone());
            changes.push(Change {
                name: u.name.clone(),
                old: (!u.old.is_empty()).then(|| u.old.clone()),
                new: u.new.clone(),
                origins: Vec::new(),
                arch: None,
            });
        }
        for name in &view.apt_new_packages {
            if seen.insert(name.clone()) {
                changes.push(Change {
                    name: name.clone(),
                    old: None,
                    new: String::new(),
                    origins: Vec::new(),
                    arch: None,
                });
            }
        }
        for name in &view.apt_updates {
            if seen.insert(name.clone()) {
                changes.push(Change {
                    name: name.clone(),
                    old: None,
                    new: String::new(),
                    origins: Vec::new(),
                    arch: None,
                });
            }
        }

        let cached_kept_back = view.kept_back.clone();
        let sim = Simulation {
            changes,
            removals: Vec::new(),
            kept_back: view.kept_back.clone(),
            phased: view.apt_phased.clone(),
            held_changed: Vec::new(),
            summary: Summary {
                upgraded: view.apt_upgrades.len() as u32,
                newly_installed: view.apt_new_packages.len() as u32,
                to_remove: 0,
                not_upgraded: view.apt_not_upgraded,
                downgraded: 0,
                reinstalled: 0,
            },
        };

        let flatpak = if !view.flatpak_updates.is_empty() {
            FlatpakCheck::Ok(view.flatpak_updates.clone())
        } else {
            match view.state("flatpak") {
                CheckState::Ok => FlatpakCheck::Ok(Vec::new()),
                CheckState::NotInstalled => FlatpakCheck::NotInstalled,
                CheckState::Failed => {
                    FlatpakCheck::Failed("cached flatpak check failed".to_owned())
                }
                CheckState::Unknown | CheckState::Skipped => {
                    if view.flatpak_installed == Some(true) {
                        FlatpakCheck::Ok(Vec::new())
                    } else {
                        FlatpakCheck::NotInstalled
                    }
                }
            }
        };

        let snap = if !view.snap_updates.is_empty() {
            SnapCheck::Ok(view.snap_updates.clone())
        } else {
            match view.state("snap") {
                CheckState::Ok => SnapCheck::Ok(Vec::new()),
                CheckState::NotInstalled | CheckState::Unknown | CheckState::Skipped => {
                    SnapCheck::NotInstalled
                }
                CheckState::Failed => SnapCheck::Failed("cached snap check failed".to_owned()),
            }
        };

        let plan = plan_of(Some(&sim), &flatpak, &snap);

        let audit = if view.dpkg_interrupted == Some(true) {
            Audit::Problems("dpkg was interrupted".to_owned())
        } else {
            Audit::Clean
        };

        Model {
            apt: Ok(sim),
            cached_kept_back,
            upgrade_action: Action::Upgrade,
            safe_full_upgrade: SafeFullUpgradeVerdict::NotNeeded,
            plan,
            audit,
            flatpak,
            snap,
            facts,
        }
    }

    /// Fast non-blocking initial model populated from the user's persistent
    /// `$XDG_CACHE_HOME/debian-update/status.json` (or legacy `/var/cache/debian-update/status.json`),
    /// so the GUI window opens immediately while the full APT/Flatpak simulation runs in a
    /// background thread.
    pub fn from_cached_status(root: &SysRoot, facts: Facts) -> Model {
        let mut rows = Vec::new();
        let mut cached_kept_back = Vec::new();
        let mut snap = SnapCheck::NotInstalled;
        if let Some(view) = read_cached_status(root) {
            cached_kept_back = view.kept_back.clone();
            let mut push = |part, count: usize| {
                if count > 0 {
                    rows.push(PlanRow {
                        part,
                        count,
                        detail: None,
                    });
                }
            };
            push(Part::Apt, view.apt_updates.len());
            push(Part::Held, view.kept_back.len());
            push(Part::Flatpak, view.flatpak_updates.len());
            push(Part::Snap, view.snap_updates.len());
            if !view.snap_updates.is_empty() {
                snap = SnapCheck::Ok(view.snap_updates);
            }
        }
        Model {
            apt: Err(String::new()),
            cached_kept_back,
            upgrade_action: Action::Upgrade,
            safe_full_upgrade: SafeFullUpgradeVerdict::NotNeeded,
            plan: Plan {
                rows,
                switched_off: Vec::new(),
            },
            audit: Audit::Clean,
            flatpak: FlatpakCheck::NotInstalled,
            snap,
            facts,
        }
    }

    /// The built-in capture.
    pub fn captured() -> Model {
        Model::load(&FixtureRunner, Facts::captured())
    }

    /// The simulation, or an empty one.
    pub fn sim(&self) -> Option<&Simulation> {
        self.apt.as_ref().ok()
    }

    /// Kept-back package names from the live simulation, falling back to cached `status.json`
    /// names while a startup refresh is still running.
    pub fn kept_back_packages(&self) -> &[String] {
        self.sim()
            .map(|s| s.kept_back.as_slice())
            .unwrap_or(&self.cached_kept_back)
    }

    /// How many updates the plan installs (APT changes and Flatpak refs).
    pub fn ready(&self) -> usize {
        self.plan
            .rows
            .iter()
            .filter(|r| matches!(r.part, Part::Apt | Part::Flatpak | Part::Snap))
            .map(|r| r.count)
            .sum()
    }

    /// How many packages wait (kept back).
    pub fn held(&self) -> usize {
        self.sim()
            .map(|s| s.kept_back.len())
            .unwrap_or_else(|| self.row(Part::Held).map_or(0, |r| r.count))
    }

    /// The row of a part, if it has one.
    pub fn row(&self, part: Part) -> Option<&PlanRow> {
        self.plan.rows.iter().find(|r| r.part == part)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;
    use std::fs;
    use std::time::{Duration, UNIX_EPOCH};

    fn write_status_json(root_dir: &std::path::Path, json: &str) {
        let dir = root_dir.join("var/cache/debian-update");
        fs::create_dir_all(&dir).expect("mkdir cache");
        fs::write(dir.join("status.json"), json).expect("write status.json");
    }

    fn write_dpkg_status_with_mtime(root_dir: &std::path::Path, mtime_secs: u64) {
        let dir = root_dir.join("var/lib/dpkg");
        fs::create_dir_all(&dir).expect("mkdir dpkg");
        let path = dir.join("status");
        let file = fs::File::create(&path).expect("create dpkg status");
        file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime_secs))
            .expect("set dpkg status mtime");
    }

    fn sample_v2_status_json(last_check_ts: u64) -> String {
        format!(
            r#"{{
                "schema_version": 2,
                "last_check_ts": {last_check_ts},
                "apt_updates": ["bash", "linux-image-6.17.9+deb14-amd64"],
                "flatpak_updates": ["org.mozilla.firefox//stable"],
                "snap_updates": [],
                "flatpak_installed": true,
                "checks": {{
                    "apt": {{ "state": "ok" }},
                    "flatpak": {{ "state": "ok" }}
                }},
                "apt": {{
                    "upgrades": [
                        {{ "name": "bash", "old": "5.2-1", "new": "5.3-1" }},
                        {{ "name": "linux-image-6.17.9+deb14-amd64", "old": "6.17.8-1", "new": "6.17.9-1" }}
                    ],
                    "new_packages": [],
                    "kept_back": ["mesa-vulkan-drivers"],
                    "phased": [],
                    "held": ["mesa-vulkan-drivers"],
                    "not_upgraded": 1
                }},
                "dpkg": {{
                    "interrupted": false,
                    "locked": false,
                    "lock_holders": []
                }}
            }}"#
        )
    }

    #[test]
    fn startup_fresh_status_skips_refresh_and_populates_updates_from_cache() {
        let dir = TempDir::new("gui-startup-fresh").expect("tempdir");
        let now = 1_800_000_000u64;
        let last_check = now - 600; // 10 minutes ago (< 3600s)
        write_status_json(dir.path(), &sample_v2_status_json(last_check));
        write_dpkg_status_with_mtime(dir.path(), last_check - 120);

        let decision =
            resolve_startup_model(&SysRoot::at(dir.path()), Facts::default(), now, false);

        assert!(
            !decision.needs_update_refresh,
            "fresh cache (< 1h) with older dpkg/status must skip startup refresh"
        );
        assert_eq!(decision.model.ready(), 3);
        assert_eq!(decision.model.held(), 1);
        let sim = decision
            .model
            .sim()
            .expect("fresh cache must populate full Simulation for Updates & Overview");
        assert_eq!(sim.changes.len(), 2);
        assert_eq!(sim.changes[0].name, "bash");
        assert_eq!(sim.changes[0].old.as_deref(), Some("5.2-1"));
        assert_eq!(sim.changes[0].new, "5.3-1");
        assert_eq!(sim.kept_back, vec!["mesa-vulkan-drivers"]);
        assert_eq!(
            decision.model.flatpak,
            FlatpakCheck::Ok(vec!["org.mozilla.firefox//stable".to_owned()])
        );
        assert_eq!(
            decision
                .model
                .row(Part::Kernel)
                .and_then(|r| r.detail.as_deref()),
            Some("6.17.9+deb14-amd64")
        );
        assert_eq!(decision.model.audit, Audit::Clean);
    }

    #[test]
    fn startup_stale_status_at_or_over_one_hour_runs_refresh() {
        let dir = TempDir::new("gui-startup-stale").expect("tempdir");
        let now = 1_800_000_000u64;
        // Exact boundary: age == STARTUP_REFRESH_TTL_SECS (3600s) -> stale.
        let last_check = now - STARTUP_REFRESH_TTL_SECS;
        write_status_json(dir.path(), &sample_v2_status_json(last_check));
        write_dpkg_status_with_mtime(dir.path(), last_check - 60);

        let decision =
            resolve_startup_model(&SysRoot::at(dir.path()), Facts::default(), now, false);
        assert!(
            decision.needs_update_refresh,
            "cache at exact 3600s TTL boundary must trigger refresh"
        );
        assert!(decision.model.sim().is_none());

        // Strictly older than 1 hour (2 hours ago).
        write_status_json(dir.path(), &sample_v2_status_json(now - 7200));
        let older = resolve_startup_model(&SysRoot::at(dir.path()), Facts::default(), now, false);
        assert!(older.needs_update_refresh);
    }

    #[test]
    fn startup_missing_or_malformed_status_runs_refresh() {
        let dir = TempDir::new("gui-startup-missing").expect("tempdir");
        let now = 1_800_000_000u64;
        let missing = resolve_startup_model(&SysRoot::at(dir.path()), Facts::default(), now, false);
        assert!(missing.needs_update_refresh);
        assert_eq!(missing.model.ready(), 0);
        assert!(missing.model.sim().is_none());

        // Malformed JSON must also trigger a refresh.
        write_status_json(dir.path(), "{ not valid json");
        let bad = resolve_startup_model(&SysRoot::at(dir.path()), Facts::default(), now, false);
        assert!(bad.needs_update_refresh);
    }

    #[test]
    fn startup_dpkg_status_newer_than_cache_runs_refresh() {
        let dir = TempDir::new("gui-startup-dpkg-newer").expect("tempdir");
        let now = 1_800_000_000u64;
        let last_check = now - 300; // 5 minutes ago (fresh by age)
        write_status_json(dir.path(), &sample_v2_status_json(last_check));
        // User ran `apt upgrade` 1 minute after last_check -> dpkg/status mtime > last_check_ts.
        write_dpkg_status_with_mtime(dir.path(), last_check + 60);

        let decision =
            resolve_startup_model(&SysRoot::at(dir.path()), Facts::default(), now, false);
        assert!(
            decision.needs_update_refresh,
            "newer /var/lib/dpkg/status must invalidate fresh cache and trigger refresh"
        );
    }

    #[test]
    fn manual_force_refresh_always_bypasses_fresh_cache() {
        let dir = TempDir::new("gui-startup-force").expect("tempdir");
        let now = 1_800_000_000u64;
        let last_check = now - 5; // 5 seconds ago
        write_status_json(dir.path(), &sample_v2_status_json(last_check));
        write_dpkg_status_with_mtime(dir.path(), last_check - 100);

        let decision =
            resolve_startup_model(&SysRoot::at(dir.path()), Facts::default(), now, true);
        assert!(
            decision.needs_update_refresh,
            "manual force_refresh must always bypass the 1-hour cache TTL"
        );
    }

    #[test]
    fn is_status_cache_fresh_rejects_failed_apt_check_and_future_timestamps() {
        let now = 1_800_000_000u64;
        let failed = StatusView::parse(&format!(
            r#"{{
                "schema_version": 2,
                "last_check_ts": {},
                "checks": {{ "apt": {{ "state": "failed" }} }}
            }}"#,
            now - 10
        ))
        .expect("parse");
        assert!(!is_status_cache_fresh(&failed, now, Some(now - 100), false));

        let future = StatusView::parse(&sample_v2_status_json(now + 10)).expect("parse");
        assert!(!is_status_cache_fresh(&future, now, Some(now - 100), false));

        // Exact edge: 3599s old with dpkg mtime equal to last_check_ts is fresh.
        let just_fresh = StatusView::parse(&sample_v2_status_json(now - 3599)).expect("parse");
        assert!(is_status_cache_fresh(
            &just_fresh,
            now,
            Some(now - 3599),
            false
        ));
    }

    #[test]
    fn debian_brand_release_distinguishes_sid_testing_and_stable() {
        let forky_sid_os = "ID=debian\nVERSION_CODENAME=forky\nPRETTY_NAME=\"Debian GNU/Linux forky/sid\"\n";
        let sid_sources = "deb http://deb.debian.org/debian/ sid main contrib non-free-firmware\n";
        assert_eq!(
            debian_brand_release(forky_sid_os, sid_sources).as_deref(),
            Some("Debian Sid")
        );

        let deb822_sid = "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: unstable\n";
        assert_eq!(
            debian_brand_release(forky_sid_os, deb822_sid).as_deref(),
            Some("Debian Sid")
        );

        let testing_sources = "deb http://deb.debian.org/debian/ testing main\n";
        assert_eq!(
            debian_brand_release(forky_sid_os, testing_sources).as_deref(),
            Some("Debian Forky")
        );

        let trixie_os = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n";
        assert_eq!(
            debian_brand_release(trixie_os, "").as_deref(),
            Some("Debian 13 Trixie")
        );

        let non_debian = "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n";
        assert_eq!(debian_brand_release(non_debian, ""), None);
    }

    #[test]
    fn from_cached_status_preserves_kept_back_packages_while_sim_is_none() {
        let dir = TempDir::new("gui-cached-kept-back").expect("tempdir");
        let now = 1_800_000_000u64;
        write_status_json(dir.path(), &sample_v2_status_json(now - 7200));

        let model = Model::from_cached_status(&SysRoot::at(dir.path()), Facts::default());
        assert!(model.sim().is_none());
        assert_eq!(model.held(), 1);
        assert_eq!(model.kept_back_packages(), ["mesa-vulkan-drivers"]);
    }
}
