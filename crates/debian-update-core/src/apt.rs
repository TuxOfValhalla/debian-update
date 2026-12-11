//! What apt would do: `apt-get -s` (simulation) as the normal user, and `apt-mark showhold`.
//!
//! `apt-get -s -o Debug::NoLocking=1` needs no root and takes no lock (fixture
//! `sid-container-20261121/apt_sim_upgrade`, apt 3.3.8). The output is read with `LC_ALL=C`:
//! * one `Inst NAME [OLD] (NEW ORIGIN[, ORIGIN] [ARCH])` line per package that is installed or
//!   upgraded (`[OLD]` is missing for a new package), `Remv NAME [OLD]` or `Purg NAME [OLD]` per
//!   removal, and `Conf` lines (ignored);
//! * headings such as `The following packages have been kept back:` with the names indented below
//!   (fixture `sid-container-held-20261121`);
//! * one summary line, `N upgraded, N newly installed, N to remove and N not upgraded.`
//!
//! The `Inst`/`Remv` lines are the truth; the headings only add what has no line of its own (kept
//! back, deferred by phasing). The summary is checked against the lines: when they disagree, or the
//! summary is missing, the result is [`AptCheck::Unknown`], never "up to date".

use crate::debver;
use crate::runner::{Cmd, CommandRunner, Output};
use crate::sysroot::SysRoot;
use std::cmp::Ordering;
use std::fmt;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

/// `apt-get` on Debian.
pub const APT_GET: &str = "/usr/bin/apt-get";
/// `apt-mark` on Debian.
pub const APT_MARK: &str = "/usr/bin/apt-mark";

/// How long one simulation may take. It reads the local lists only, so this is generous.
pub const SIM_TIMEOUT: Duration = Duration::from_secs(120);

/// What to simulate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// `apt-get upgrade --with-new-pkgs`: installs new dependency packages required by upgrades
    /// (same as Debian's `apt upgrade`), but never removes any package; anything needing a removal
    /// stays kept back.
    Upgrade,
    /// `apt-get full-upgrade`: may remove packages.
    FullUpgrade,
    /// `apt-get autoremove`.
    Autoremove,
    /// `apt-get install <packages>` (a kept-back package, to see what installing it would do).
    Install(Vec<PackageName>),
}

/// A package name that is safe to put on an apt command line: Debian's rules (`deb-control(5)`:
/// lower-case letters, digits, `+`, `-`, `.`, at least two characters, starting with a letter or
/// digit), optionally with `:ARCH`. So it can never be read as an option.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageName(String);

impl PackageName {
    /// `None` when `name` is not a valid Debian package name.
    pub fn new(name: &str) -> Option<PackageName> {
        let (pkg, arch) = match name.split_once(':') {
            Some((p, a)) => (p, Some(a)),
            None => (name, None),
        };
        let mut chars = pkg.chars();
        let first_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let rest_ok = chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'));
        let arch_ok = arch.is_none_or(|a| {
            !a.is_empty()
                && a.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        });
        (pkg.len() >= 2 && first_ok && rest_ok && arch_ok).then(|| PackageName(name.to_owned()))
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PackageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Persistent unprivileged per-user APT list/cache directories under
/// `$XDG_CACHE_HOME/debian-update/apt/` (or `$HOME/.cache/debian-update/apt/`).
///
/// Storing APT lists in the user's persistent cache directory lets background update checks run
/// completely without root privileges while still comparing against the real system
/// `/var/lib/dpkg/status` and preserving known available updates across reboots and offline periods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AptListCache {
    /// Persistent user `Dir::State::lists` directory.
    pub lists_dir: PathBuf,
    /// Persistent user `Dir::Cache` directory (`pkgcache.bin` / `srcpkgcache.bin` only).
    pub cache_dir: PathBuf,
}

impl AptListCache {
    /// Derives `apt/lists` and `apt/cache` under `cache_root` (typically `$XDG_CACHE_HOME/debian-update`).
    pub fn for_cache_root(cache_root: &Path) -> Self {
        let apt_root = cache_root.join("apt");
        Self {
            lists_dir: apt_root.join("lists"),
            cache_dir: apt_root.join("cache"),
        }
    }

    /// Creates `lists/partial` and `cache/archives/partial` privately (`0700`), refusing symlinks.
    pub fn ensure_dirs(&self) -> io::Result<()> {
        for dir in [
            self.lists_dir.as_path(),
            self.lists_dir.join("partial").as_path(),
            self.cache_dir.as_path(),
            self.cache_dir.join("archives").as_path(),
            self.cache_dir.join("archives/partial").as_path(),
        ] {
            if let Ok(meta) = std::fs::symlink_metadata(dir) {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is a symbolic link", dir.display()),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is not a directory", dir.display()),
                    ));
                }
            } else {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
            }
        }
        Ok(())
    }

    /// Returns true if `lists_dir` contains at least one fetched `*Release` or `*InRelease` file.
    pub fn has_lists(&self) -> bool {
        latest_release_mtime(&self.lists_dir).is_some()
    }
}

/// Persistent per-user cache root: `$XDG_CACHE_HOME/debian-update`, else `$HOME/.cache/debian-update`.
pub fn user_cache_root() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".cache"))
        })?;
    Some(base.join("debian-update"))
}

/// Persistent per-user `status.json` path (`$XDG_CACHE_HOME/debian-update/status.json`).
pub fn user_status_path() -> Option<PathBuf> {
    user_cache_root().map(|d| d.join("status.json"))
}

/// Persistent per-user APT list/cache paths (`$XDG_CACHE_HOME/debian-update/apt/{lists,cache}`).
pub fn user_apt_cache() -> Option<AptListCache> {
    user_cache_root().map(|d| AptListCache::for_cache_root(&d))
}

/// Newest modification time (seconds since UNIX epoch) of `*InRelease` / `*Release` in `lists_dir`.
pub fn latest_release_mtime(lists_dir: &Path) -> Option<u64> {
    std::fs::read_dir(lists_dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name();
            let n = n.to_string_lossy();
            n.ends_with("_InRelease") || n.ends_with("_Release")
        })
        .filter_map(|e| e.metadata().ok()?.modified().ok())
        .filter_map(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .max()
}

/// Picks the fresher APT list cache for read-only simulation: returns the persistent user cache
/// when it holds fetched release lists that are at least as recent as `<root>/var/lib/apt/lists`
/// (or when system lists are missing); otherwise returns `None` so APT uses the fresher system lists.
pub fn best_user_apt_cache(root: &SysRoot) -> Option<AptListCache> {
    let cache = user_apt_cache()?;
    let user_ts = latest_release_mtime(&cache.lists_dir)?;
    let sys_ts = latest_release_mtime(&root.path("/var/lib/apt/lists")).unwrap_or(0);
    (user_ts >= sys_ts).then_some(cache)
}

/// Unprivileged `apt-get -q update` command targeting a persistent user [`AptListCache`].
///
/// Downloads only compact binary package lists (skipping DEP-11 icons, translations, and `deb-src`
/// tarballs) with full APT GPG signature verification, without root privileges or touching `/var`.
pub fn refresh_user_lists_cmd(cache: &AptListCache, timeout: Duration) -> Cmd {
    Cmd::parsed(APT_GET)
        .args([
            "-q".to_owned(),
            "update".to_owned(),
            "-o".to_owned(),
            format!("Dir::State::lists={}", cache.lists_dir.display()),
            "-o".to_owned(),
            format!("Dir::Cache={}", cache.cache_dir.display()),
            "-o".to_owned(),
            "APT::Sandbox::User=".to_owned(),
            "-o".to_owned(),
            "Debug::NoLocking=1".to_owned(),
            "-o".to_owned(),
            "Acquire::GzipIndexes=true".to_owned(),
            "-o".to_owned(),
            "Acquire::Languages=none".to_owned(),
            "-o".to_owned(),
            "Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false".to_owned(),
            "-o".to_owned(),
            "Acquire::IndexTargets::deb::DEP-11-icons-small::DefaultEnabled=false".to_owned(),
            "-o".to_owned(),
            "Acquire::IndexTargets::deb::DEP-11-icons::DefaultEnabled=false".to_owned(),
            "-o".to_owned(),
            "Acquire::IndexTargets::deb::DEP-11-icons-hidpi::DefaultEnabled=false".to_owned(),
            "-o".to_owned(),
            "Acquire::IndexTargets::deb::DEP-11-icons-large::DefaultEnabled=false".to_owned(),
            "-o".to_owned(),
            "Acquire::IndexTargets::deb::DEP-11-icons-large-hidpi::DefaultEnabled=false"
                .to_owned(),
            "-o".to_owned(),
            "Acquire::IndexTargets::deb-src::Sources::DefaultEnabled=false".to_owned(),
        ])
        .timeout(timeout)
}

/// The simulation call for `action`: as the normal user, no lock, `LC_ALL=C`.
pub fn sim_cmd(action: &Action) -> Cmd {
    sim_cmd_with_lists(action, None)
}

/// The simulation call for `action`, optionally reading package indexes from a persistent user
/// [`AptListCache`] while always comparing against the host's live `/var/lib/dpkg/status`.
pub fn sim_cmd_with_lists(action: &Action, cache: Option<&AptListCache>) -> Cmd {
    let mut cmd = Cmd::parsed(APT_GET)
        .args(["-s", "-o", "Debug::NoLocking=1"])
        .timeout(SIM_TIMEOUT);
    if let Some(c) = cache {
        cmd = cmd.args([
            "-o".to_owned(),
            format!("Dir::State::lists={}", c.lists_dir.display()),
            "-o".to_owned(),
            format!("Dir::Cache={}", c.cache_dir.display()),
        ]);
    }
    match action {
        Action::Upgrade => cmd.args(["upgrade", "--with-new-pkgs"]),
        Action::FullUpgrade => cmd.arg("full-upgrade"),
        Action::Autoremove => cmd.arg("autoremove"),
        Action::Install(pkgs) => cmd
            .arg("install")
            .args(pkgs.iter().map(|p| p.as_str().to_owned())),
    }
}

/// `apt-mark showhold`.
pub fn showhold_cmd() -> Cmd {
    Cmd::parsed(APT_MARK).arg("showhold").timeout(SIM_TIMEOUT)
}

/// `apt-mark showmanual`.
pub fn showmanual_cmd() -> Cmd {
    Cmd::parsed(APT_MARK).arg("showmanual").timeout(SIM_TIMEOUT)
}

/// One package that would be installed, upgraded, downgraded or reinstalled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The package (with `:arch` when apt printed it).
    pub name: String,
    /// The installed version; `None` for a new package.
    pub old: Option<String>,
    /// The version apt would install.
    pub new: String,
    /// Where it comes from, as apt prints it (`Debian:unstable`).
    pub origins: Vec<String>,
    /// The architecture (`amd64`, `all`).
    pub arch: Option<String>,
}

/// What kind of change a [`Change`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    /// Not installed before.
    New,
    /// A newer version.
    Upgrade,
    /// An older version (only with pins or a removed suite).
    Downgrade,
    /// The same version again.
    Reinstall,
    /// One of the versions is not a Debian version; treated as a change of unknown direction.
    Unknown,
}

impl Change {
    /// New, upgrade, downgrade or reinstall, by dpkg's version order.
    pub fn kind(&self) -> ChangeKind {
        let Some(old) = &self.old else {
            return ChangeKind::New;
        };
        match debver::compare(old, &self.new) {
            Some(Ordering::Less) => ChangeKind::Upgrade,
            Some(Ordering::Greater) => ChangeKind::Downgrade,
            Some(Ordering::Equal) => ChangeKind::Reinstall,
            None => ChangeKind::Unknown,
        }
    }
}

/// One package that would be removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    /// The package.
    pub name: String,
    /// The installed version, when apt printed it.
    pub version: Option<String>,
    /// True for `Purg` (configuration files go too).
    pub purge: bool,
}

/// The numbers of apt's summary line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// `N upgraded`.
    pub upgraded: u32,
    /// `N newly installed`.
    pub newly_installed: u32,
    /// `N to remove`.
    pub to_remove: u32,
    /// `N not upgraded`.
    pub not_upgraded: u32,
    /// `N downgraded` (only printed when there are any).
    pub downgraded: u32,
    /// `N reinstalled` (only printed when there are any).
    pub reinstalled: u32,
}

/// One parsed simulation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Simulation {
    /// Every `Inst` line, in apt's order.
    pub changes: Vec<Change>,
    /// Every `Remv`/`Purg` line.
    pub removals: Vec<Removal>,
    /// The packages under "have been kept back", sorted.
    pub kept_back: Vec<String>,
    /// The packages under "deferred due to phasing", sorted.
    pub phased: Vec<String>,
    /// The packages under "held packages will be changed" (an install of a held package), sorted.
    pub held_changed: Vec<String>,
    /// The summary line.
    pub summary: Summary,
}

impl Simulation {
    /// The changes that are upgrades (or of unknown direction), not new packages.
    pub fn upgrades(&self) -> impl Iterator<Item = &Change> {
        self.changes
            .iter()
            .filter(|c| matches!(c.kind(), ChangeKind::Upgrade | ChangeKind::Unknown))
    }

    /// The new packages.
    pub fn new_packages(&self) -> impl Iterator<Item = &Change> {
        self.changes.iter().filter(|c| c.kind() == ChangeKind::New)
    }

    /// True when apt would do nothing.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && self.removals.is_empty()
    }
}

/// Why a simulation could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// No summary line: the output is not what apt-get -s prints.
    NoSummary,
    /// An `Inst`/`Remv`/`Purg` line that does not have the expected form.
    BadLine(String),
    /// The summary and the lines disagree.
    Mismatch(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::NoSummary => f.write_str("apt-get printed no summary line"),
            ParseError::BadLine(l) => {
                write!(f, "apt-get printed a line that could not be read: {l:?}")
            }
            ParseError::Mismatch(m) => write!(f, "apt-get's summary does not match its lines: {m}"),
        }
    }
}

#[derive(Clone, Copy)]
enum List {
    KeptBack,
    Phased,
    HeldChanged,
    IgnoredEsm,
    Other,
}

/// Returns `true` when `line` is an Ubuntu Pro / ESM promotional notice injected by
/// `/etc/apt/apt.conf.d/20apt-esm-hook.conf` (`ubuntu-pro-client`).
///
/// Never matches real `Inst`/`Remv`/`Purg`/`Conf` lines, APT summary lines, or real package
/// tokens such as `ubuntu-pro-client`.
#[must_use]
pub fn is_ubuntu_pro_nag_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("Inst ")
        || trimmed.starts_with("Remv ")
        || trimmed.starts_with("Purg ")
        || trimmed.starts_with("Conf ")
        || trimmed.starts_with("E: ")
        || trimmed.starts_with("W: ")
        || parse_summary(trimmed).is_some()
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("ubuntu pro")
        || lower.contains("https://ubuntu.com/pro")
        || lower.contains("https://ubuntu.com/esm")
        || lower.contains("ubuntu.com/pro")
        || lower.contains("ubuntu.com/esm")
        || lower.contains("esm-apps")
        || lower.contains("esm-infra")
        || lower.contains("enable esm apps")
        || lower.contains("sudo pro status")
        || lower.contains("pro security-status")
        || lower.contains("pro attach")
        || lower.contains("additional future security updates")
        || lower.ends_with("standard lts security updates")
}

/// Removes Ubuntu Pro / ESM promotional notice blocks (headings, indented ESM-only package lists,
/// and promo footers) from APT output while preserving all real package lines and summaries.
#[must_use]
pub fn strip_ubuntu_pro_notices(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_esm_block = false;
    for line in text.lines() {
        if in_esm_block {
            if line.starts_with("  ") || line.starts_with('\t') {
                continue;
            }
            in_esm_block = false;
        }
        if is_ubuntu_pro_nag_line(line) {
            if line.trim_end().ends_with(':') {
                in_esm_block = true;
            }
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(line);
    }
    if text.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out
}

fn heading(line: &str) -> Option<List> {
    let l = line.strip_suffix(':')?;
    if is_ubuntu_pro_nag_line(line) {
        return Some(List::IgnoredEsm);
    }
    if !l.starts_with("The following") && !l.ends_with("Not upgrading") {
        return None;
    }
    Some(if l.contains("kept back") || l == "Not upgrading" {
        List::KeptBack
    } else if l.contains("deferred due to phasing") {
        List::Phased
    } else if l.contains("held packages will be changed") {
        List::HeldChanged
    } else {
        List::Other
    })
}

/// Parses the stdout of `apt-get -s` (run with `LC_ALL=C`).
pub fn parse_simulation(text: &str) -> Result<Simulation, ParseError> {
    let mut sim = Simulation::default();
    let mut summary = None;
    let mut list = List::Other;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("  ") {
            if matches!(list, List::IgnoredEsm) || is_ubuntu_pro_nag_line(line) {
                continue;
            }
            let target = match list {
                List::KeptBack => &mut sim.kept_back,
                List::Phased => &mut sim.phased,
                List::HeldChanged => &mut sim.held_changed,
                List::IgnoredEsm | List::Other => continue,
            };
            target.extend(rest.split_whitespace().map(str::to_owned));
            continue;
        }
        list = List::Other;
        if is_ubuntu_pro_nag_line(line) {
            if line.trim_end().ends_with(':') {
                list = List::IgnoredEsm;
            }
            continue;
        }
        if let Some(h) = heading(line) {
            list = h;
        } else if let Some(rest) = line.strip_prefix("Inst ") {
            sim.changes
                .push(parse_inst(rest).ok_or_else(|| ParseError::BadLine(line.to_owned()))?);
        } else if let Some(rest) = line.strip_prefix("Remv ") {
            sim.removals.push(parse_remv(rest, false));
        } else if let Some(rest) = line.strip_prefix("Purg ") {
            sim.removals.push(parse_remv(rest, true));
        } else if let Some(s) = parse_summary(line) {
            summary = Some(s);
        }
    }
    sim.summary = summary.ok_or(ParseError::NoSummary)?;
    for v in [&mut sim.kept_back, &mut sim.phased, &mut sim.held_changed] {
        v.sort();
        v.dedup();
    }
    check_summary(&sim)?;
    Ok(sim)
}

fn check_summary(sim: &Simulation) -> Result<(), ParseError> {
    let s = sim.summary;
    let new = sim.new_packages().count();
    let other = sim.changes.len() - new;
    let said = s.upgraded + s.downgraded + s.reinstalled;
    let mismatch = |what: &str, lines: usize, said: u32| {
        ParseError::Mismatch(format!("{lines} {what} lines, summary says {said}"))
    };
    if new != s.newly_installed as usize {
        return Err(mismatch("new-package", new, s.newly_installed));
    }
    if sim.removals.len() != s.to_remove as usize {
        return Err(mismatch("removal", sim.removals.len(), s.to_remove));
    }
    if other != said as usize {
        return Err(mismatch("upgrade", other, said));
    }
    Ok(())
}

/// `NAME [OLD] (NEW ORIGIN, ORIGIN [ARCH]) ...`
fn parse_inst(rest: &str) -> Option<Change> {
    let (name, rest) = rest.split_once(' ')?;
    let rest = rest.trim_start();
    let (old, rest) = match rest.strip_prefix('[') {
        Some(r) => {
            let (old, r) = r.split_once(']')?;
            (Some(old.to_owned()), r.trim_start())
        }
        None => (None, rest),
    };
    let inner = rest.strip_prefix('(')?;
    let inner = &inner[..inner.find(')')?];
    let (new, tail) = inner.split_once(' ').unwrap_or((inner, ""));
    let (origins, arch) = match tail
        .rfind(" [")
        .or_else(|| tail.starts_with('[').then_some(0))
    {
        Some(i) => {
            let a = tail[i..]
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            (&tail[..i], Some(a.to_owned()))
        }
        None => (tail, None),
    };
    if name.is_empty() || new.is_empty() {
        return None;
    }
    Some(Change {
        name: name.to_owned(),
        old,
        new: new.to_owned(),
        origins: origins
            .split(',')
            .map(str::trim)
            .filter(|o| !o.is_empty())
            .map(str::to_owned)
            .collect(),
        arch,
    })
}

/// `NAME [OLD] ...`
fn parse_remv(rest: &str, purge: bool) -> Removal {
    let (name, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let version = rest
        .trim_start()
        .strip_prefix('[')
        .and_then(|r| r.split_once(']'))
        .map(|(v, _)| v.to_owned());
    Removal {
        name: name.to_owned(),
        version,
        purge,
    }
}

/// `7 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.` apt-get adds `N downgraded, `
/// and `N reinstalled, ` before `to remove` when there are any.
fn parse_summary(line: &str) -> Option<Summary> {
    let line = line.strip_suffix('.')?;
    let (left, not_up) = line.rsplit_once(" and ")?;
    let mut s = Summary::default();
    let mut seen = 0u8;
    for part in left.split(", ").chain(std::iter::once(not_up)) {
        let (n, label) = part.trim().split_once(' ')?;
        let n: u32 = n.parse().ok()?;
        let (slot, bit) = match label {
            "upgraded" => (&mut s.upgraded, 1),
            "newly installed" => (&mut s.newly_installed, 2),
            "to remove" => (&mut s.to_remove, 4),
            "not upgraded" => (&mut s.not_upgraded, 8),
            "downgraded" => (&mut s.downgraded, 16),
            "reinstalled" => (&mut s.reinstalled, 32),
            _ => return None,
        };
        if seen & bit != 0 {
            return None;
        }
        seen |= bit;
        *slot = n;
    }
    (seen & 15 == 15).then_some(s)
}

/// The result of one simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AptCheck {
    /// apt answered and its output was read.
    Ok(Simulation),
    /// apt did not run, timed out or reported an error (`E:` line, or the exit code).
    Failed(String),
    /// apt ran, but its output could not be read.
    Unknown(String),
}

/// Runs the simulation of `action`.
pub fn simulate(runner: &dyn CommandRunner, action: &Action) -> AptCheck {
    simulate_with_lists(runner, action, None)
}

/// Runs the simulation of `action`, optionally using a persistent user [`AptListCache`].
pub fn simulate_with_lists(
    runner: &dyn CommandRunner,
    action: &Action,
    cache: Option<&AptListCache>,
) -> AptCheck {
    match runner.run(&sim_cmd_with_lists(action, cache)) {
        Ok(out) => interpret(&out),
        Err(e) => AptCheck::Failed(format!("apt-get could not run: {e}")),
    }
}

/// Turns one finished `apt-get -s` into a result.
pub fn interpret(out: &Output) -> AptCheck {
    if out.timed_out {
        return AptCheck::Failed("apt-get timed out".into());
    }
    if !out.success() {
        let stderr = out.stderr_text();
        let reason = stderr
            .lines()
            .find_map(|l| l.strip_prefix("E: "))
            .map(str::to_owned)
            .unwrap_or_else(|| match out.code {
                Some(c) => format!("apt-get exited with code {c}"),
                None => "apt-get was stopped by a signal".to_owned(),
            });
        return AptCheck::Failed(reason);
    }
    match parse_simulation(&out.stdout_text()) {
        Ok(sim) => AptCheck::Ok(sim),
        Err(e) => AptCheck::Unknown(e.to_string()),
    }
}

/// Reads `apt-mark showhold`: one package per line, sorted. `Err` when it did not run or failed.
pub fn held(runner: &dyn CommandRunner) -> Result<Vec<String>, String> {
    let out = runner
        .run(&showhold_cmd())
        .map_err(|e| format!("apt-mark could not run: {e}"))?;
    if out.timed_out || !out.success() {
        return Err(format!(
            "apt-mark showhold failed: {}",
            out.stderr_text().trim()
        ));
    }
    let mut v: Vec<String> = out
        .stdout_text()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    v.sort();
    v.dedup();
    Ok(v)
}

/// Reads `apt-mark showmanual` and returns normalized base package names (with `:arch` stripped).
/// Fails closed with `Err` if `apt-mark` did not run cleanly.
pub fn manual_packages(
    runner: &dyn CommandRunner,
) -> Result<std::collections::BTreeSet<String>, String> {
    let out = runner
        .run(&showmanual_cmd())
        .map_err(|e| format!("apt-mark could not run: {e}"))?;
    if out.timed_out || !out.success() {
        return Err(format!(
            "apt-mark showmanual failed: {}",
            out.stderr_text().trim()
        ));
    }
    let mut set = std::collections::BTreeSet::new();
    for line in out.stdout_text().lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let base = trimmed.split_once(':').map_or(trimmed, |(b, _)| b);
        if !base.is_empty() {
            set.insert(base.to_owned());
        }
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::FakeRunner;
    use crate::testkit::fixtures::{Fixture, SID_CONTAINER, SID_CONTAINER_HELD};

    fn sim(set: &str, name: &str) -> Simulation {
        let f = Fixture::load(set, name).expect("fixture");
        match interpret(&f.output()) {
            AptCheck::Ok(s) => s,
            other => panic!("{}: {other:?}", f.id),
        }
    }

    #[test]
    fn container_upgrade_has_seven_upgrades() {
        let s = sim(SID_CONTAINER, "apt_sim_upgrade");
        let names: Vec<&str> = s.changes.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "bash",
                "dash",
                "sysvinit-utils",
                "libcap2",
                "liblz4-1",
                "libsystemd0",
                "libudev1"
            ]
        );
        assert!(s.changes.iter().all(|c| c.kind() == ChangeKind::Upgrade));
        assert_eq!(s.upgrades().count(), 7);
        assert!(s.kept_back.is_empty() && s.removals.is_empty());
        assert_eq!(
            s.summary,
            Summary {
                upgraded: 7,
                ..Summary::default()
            }
        );
        let lz4 = &s.changes[4];
        assert_eq!(lz4.old.as_deref(), Some("1.10.0-10"));
        assert_eq!(lz4.new, "1.11.1-2");
        assert_eq!(lz4.origins, ["Debian:unstable"]);
        assert_eq!(lz4.arch.as_deref(), Some("amd64"));
    }

    #[test]
    fn full_upgrade_and_autoremove_parse() {
        let f = sim(SID_CONTAINER, "apt_sim_full_upgrade");
        assert_eq!(f.upgrades().count(), 7);
        let a = sim(SID_CONTAINER, "apt_sim_autoremove");
        assert!(a.is_empty());
        assert_eq!(a.summary.not_upgraded, 7);
    }

    #[test]
    fn held_packages_are_kept_back() {
        let s = sim(SID_CONTAINER_HELD, "apt_sim_upgrade");
        assert_eq!(s.kept_back, ["bash", "libsystemd0"]);
        assert_eq!(s.upgrades().count(), 5);
        assert_eq!(s.summary.not_upgraded, 2);
        assert!(s.changes.iter().all(|c| !s.kept_back.contains(&c.name)));
    }

    #[test]
    fn installing_a_held_package_names_it() {
        let s = sim(SID_CONTAINER_HELD, "kept_sim_install_bash");
        assert_eq!(s.held_changed, ["bash"]);
        assert_eq!(s.changes.len(), 1);
        assert!(s.removals.is_empty());
    }

    #[test]
    fn the_upgradable_list_agrees_with_the_simulation() {
        // `apt list --upgradable`: `name/suite new arch [upgradable from: old]`.
        let list = Fixture::load(SID_CONTAINER, "apt_list_upgradable").expect("list");
        let s = sim(SID_CONTAINER, "apt_sim_full_upgrade");
        let mut n = 0;
        for line in list
            .stdout_text()
            .lines()
            .filter(|l| l.contains("upgradable from"))
        {
            let name = line.split('/').next().expect("name");
            let new = line.split_whitespace().nth(1).expect("new");
            let c = s.changes.iter().find(|c| c.name == name).expect(name);
            assert_eq!(c.new, new);
            n += 1;
        }
        assert_eq!(n, s.changes.len());
    }

    #[test]
    fn simulate_runs_the_captured_command() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("fixtures");
        assert!(
            matches!(simulate(&fake, &Action::Upgrade), AptCheck::Ok(s) if s.changes.len() == 7)
        );
        let call = &fake.calls_to("apt-get")[0];
        assert_eq!(call.argv[0], APT_GET);
        assert!(call.env.contains(&("LC_ALL".into(), "C".into())));
    }

    #[test]
    fn held_reads_showhold() {
        let held_fake = FakeRunner::from_capture(SID_CONTAINER_HELD).expect("fixtures");
        assert_eq!(held(&held_fake).expect("held"), ["bash", "libsystemd0"]);
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("fixtures");
        assert!(held(&fake).expect("held").is_empty());
    }

    #[test]
    fn simulate_install_of_a_kept_back_package() {
        let fake = FakeRunner::from_capture(SID_CONTAINER_HELD).expect("fixtures");
        let pkg = PackageName::new("libsystemd0").expect("name");
        let AptCheck::Ok(s) = simulate(&fake, &Action::Install(vec![pkg])) else {
            panic!("no simulation");
        };
        assert_eq!(s.held_changed, ["libsystemd0"]);
    }

    // The lines below are taken from real apt 3.3.8 output in the sid container (as root in a
    // throwaway container: `apt-get -s remove needrestart`, `purge`, `install less`).
    #[test]
    fn removals_purges_and_new_packages() {
        let text = "\
The following packages will be REMOVED:
  needrestart
0 upgraded, 0 newly installed, 1 to remove and 7 not upgraded.
Remv needrestart [3.11-1.2]
";
        let s = parse_simulation(text).expect("sim");
        assert_eq!(
            s.removals,
            [Removal {
                name: "needrestart".into(),
                version: Some("3.11-1.2".into()),
                purge: false
            }]
        );
        let s = parse_simulation(&text.replace("Remv", "Purg")).expect("sim");
        assert!(s.removals[0].purge);
        let s = parse_simulation(
            "0 upgraded, 1 newly installed, 0 to remove and 7 not upgraded.\n\
             Inst less (710+really668-1 Debian:unstable [amd64])\n",
        )
        .expect("sim");
        assert_eq!(s.changes[0].kind(), ChangeKind::New);
        assert_eq!(s.changes[0].new, "710+really668-1");
    }

    #[test]
    fn several_origins_and_trailing_marks() {
        let c = parse_inst("libfoo:i386 [1.0-1] (1.1-1 Debian:unstable, Debian:testing [i386]) []")
            .expect("inst");
        assert_eq!(c.name, "libfoo:i386");
        assert_eq!(c.origins, ["Debian:unstable", "Debian:testing"]);
        assert_eq!(c.arch.as_deref(), Some("i386"));
        assert_eq!(c.kind(), ChangeKind::Upgrade);
        let c = parse_inst("foo [2.0-1] (1.0-1 local [all])").expect("inst");
        assert_eq!(c.kind(), ChangeKind::Downgrade);
    }

    #[test]
    fn summary_with_downgrades_and_reinstalls() {
        let s = parse_summary("1 upgraded, 0 newly installed, 1 downgraded, 2 reinstalled, 0 to remove and 3 not upgraded.")
            .expect("summary");
        assert_eq!(
            (s.upgraded, s.downgraded, s.reinstalled, s.not_upgraded),
            (1, 1, 2, 3)
        );
        assert_eq!(
            parse_summary("1 upgraded, 0 newly installed and 3 not upgraded."),
            None
        );
        assert_eq!(
            parse_summary(
                "1 upgraded, 1 upgraded, 0 newly installed, 0 to remove and 3 not upgraded."
            ),
            None
        );
        assert_eq!(
            parse_summary("1 upgraded, 0 newly installed, 0 to remove and 3 not upgraded"),
            None
        );
    }

    #[test]
    fn output_without_a_summary_is_unknown_not_up_to_date() {
        let out = Output {
            code: Some(0),
            stdout: b"Reading package lists...\n".to_vec(),
            ..Output::default()
        };
        assert!(matches!(interpret(&out), AptCheck::Unknown(_)));
        let wrong = "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n";
        assert!(matches!(
            parse_simulation(wrong),
            Err(ParseError::Mismatch(_))
        ));
        assert!(matches!(
            parse_simulation(
                "Inst broken\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
            ),
            Err(ParseError::BadLine(_))
        ));
    }

    #[test]
    fn errors_report_the_e_line() {
        let out = Output {
            code: Some(100),
            stderr: b"W: something\nE: The package lists or status file could not be parsed or opened.\n".to_vec(),
            ..Output::default()
        };
        assert_eq!(
            interpret(&out),
            AptCheck::Failed(
                "The package lists or status file could not be parsed or opened.".into()
            )
        );
        let out = Output {
            timed_out: true,
            ..Output::default()
        };
        assert!(matches!(interpret(&out), AptCheck::Failed(m) if m.contains("timed out")));
        let fake = FakeRunner::new().not_installed("apt-get");
        assert!(matches!(
            simulate(&fake, &Action::Upgrade),
            AptCheck::Failed(_)
        ));
    }

    #[test]
    fn package_names_follow_debian_rules() {
        for ok in [
            "bash",
            "liblz4-1",
            "libstdc++6",
            "g++",
            "0ad",
            "libc6:i386",
            "python3.13",
        ] {
            assert!(PackageName::new(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "a",
            "-o",
            "--purge",
            "Bash",
            "foo bar",
            "foo;rm",
            "foo:",
            "foo/unstable",
            ".x",
        ] {
            assert!(PackageName::new(bad).is_none(), "{bad}");
        }
        let cmd = sim_cmd(&Action::Install(vec![PackageName::new("bash").expect("n")]));
        assert_eq!(
            cmd.argv(),
            [APT_GET, "-s", "-o", "Debug::NoLocking=1", "install", "bash"]
        );
    }
}
