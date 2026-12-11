//! Snap: the pending refreshes, from `snap refresh --list`. Snap is supported but fully optional
//! (`docs/PROJECT_PLAN_2.0.md` §9.1, answer 10). **Report only**: never `snap refresh` itself.
//!
//! When snap runs and exits 0, the result is [`SnapCheck::Ok`]: the names are read from the
//! heading-plus-rows table (`tail -n +2 | awk '{print $1}'`, verified against live Kubuntu
//! `snap refresh --list` output). Output that does not fit the expected shape gives no names at all.

use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// snap on Debian (package `snapd`).
pub const SNAP: &str = "/usr/bin/snap";

/// Linux Mint APT pin blocking `snapd` by distribution policy.
pub const NOSNAP_PREF_PATH: &str = "/etc/apt/preferences.d/nosnap.pref";

/// APT preferences drop-in directory inspected for negative `snapd` pins.
pub const APT_PREFERENCES_D: &str = "/etc/apt/preferences.d";

/// Linux Mint Update Manager autostart desktop entry.
pub const MINTUPDATE_AUTOSTART_PATH: &str = "/etc/xdg/autostart/mintupdate.desktop";

/// Linux Mint Update Manager binary.
pub const MINTUPDATE_BIN: &str = "/usr/bin/mintupdate";

/// Maximum bytes read from an APT preferences or desktop file during policy inspection.
const MAX_POLICY_FILE_BYTES: u64 = 64 * 1024;

/// How long `snap refresh --list` may take: snapd asks the store.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(60);

/// The result of `snap refresh --list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapCheck {
    /// snap ran and exited 0, yielding pending snap names.
    Ok(Vec<String>),
    /// Legacy unverified variant kept for compatibility.
    Unverified(Vec<String>),
    /// snap is not installed: nothing to check.
    NotInstalled,
    /// snap failed (exit code, time-out, snapd not reachable).
    Failed(String),
}

/// `snap refresh --list`.
pub fn list_cmd() -> Cmd {
    Cmd::parsed(SNAP)
        .args(["refresh", "--list"])
        .timeout(LIST_TIMEOUT)
}

/// Read-only Linux Mint / distribution Snap & update-manager coexistence policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapPolicy {
    /// True when `/etc/apt/preferences.d/nosnap.pref` (or another preferences drop-in pinning
    /// `Package: snapd` with negative priority) disables Snap by distribution policy.
    pub nosnap_pinned: bool,
    /// Logical path of the APT preferences file blocking `snapd`, when present.
    pub nosnap_pref_path: Option<PathBuf>,
    /// True when Linux Mint's `mintupdate` is detected as installed or autostarted alongside
    /// `debian-update`.
    pub mintupdate_coexistence: bool,
    /// Calm guidance note surfaced when `mintupdate` coexists with `debian-update-tray`.
    pub mintupdate_note: Option<String>,
}

/// Returns `true` when `root` has Linux Mint's `/etc/apt/preferences.d/nosnap.pref` (or another
/// APT preferences drop-in assigning a negative `Pin-Priority` to `snapd`).
#[must_use]
pub fn is_nosnap_pinned(root: &SysRoot) -> bool {
    detect_nosnap_pref(root).is_some()
}

/// Returns `true` when Linux Mint's Update Manager (`mintupdate`) is installed or enabled via
/// `/etc/xdg/autostart/mintupdate.desktop` under `root`.
#[must_use]
pub fn detect_mintupdate_coexistence(root: &SysRoot) -> bool {
    let autostart = root.path(MINTUPDATE_AUTOSTART_PATH);
    if let Some(text) = read_bounded_regular(root, &autostart) {
        let hidden = text.lines().any(|l| {
            let t = l.trim();
            t.eq_ignore_ascii_case("Hidden=true") || t.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
        });
        if !hidden {
            return true;
        }
    }
    fs::symlink_metadata(root.path(MINTUPDATE_BIN))
        .is_ok_and(|m| m.file_type().is_file() || m.file_type().is_symlink())
}

/// Passively inspects Snap blocking policy (`nosnap.pref`) and `mintupdate` coexistence under
/// `root`.
#[must_use]
pub fn inspect_policy(root: &SysRoot) -> SnapPolicy {
    let nosnap_pref_path = detect_nosnap_pref(root);
    let nosnap_pinned = nosnap_pref_path.is_some();
    let mintupdate_coexistence = detect_mintupdate_coexistence(root);
    let mintupdate_note = mintupdate_coexistence.then(|| {
        "Linux Mint's Update Manager (mintupdate) is active in your panel; you can disable its autostart in Startup Applications if you prefer DebianUpdate's tray.".to_owned()
    });
    SnapPolicy {
        nosnap_pinned,
        nosnap_pref_path,
        mintupdate_coexistence,
        mintupdate_note,
    }
}

fn detect_nosnap_pref(root: &SysRoot) -> Option<PathBuf> {
    let direct = root.path(NOSNAP_PREF_PATH);
    if let Some(content) = read_bounded_regular(root, &direct) {
        // Canonical Linux Mint `nosnap.pref`: treat as active unless explicitly overridden with a
        // positive pin for snapd.
        if !explicitly_allows_snapd(&content) {
            return Some(PathBuf::from(NOSNAP_PREF_PATH));
        }
    }

    let dir = root.path(APT_PREFERENCES_D);
    let Ok(entries) = fs::read_dir(&dir) else {
        return None;
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .collect();
    names.sort();
    for name in names.into_iter().take(128) {
        if name.starts_with('.') {
            continue;
        }
        let path = dir.join(&name);
        if let Some(content) = read_bounded_regular(root, &path)
            && pins_snapd_negative(&content)
        {
            return Some(Path::new(APT_PREFERENCES_D).join(name));
        }
    }
    None
}

fn read_bounded_regular(root: &SysRoot, path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        let root_canon = fs::canonicalize(root.base()).ok()?;
        let resolved = fs::canonicalize(path).ok()?;
        if !resolved.starts_with(&root_canon) {
            return None;
        }
        let target_meta = fs::metadata(&resolved).ok()?;
        if !target_meta.is_file() || target_meta.len() > MAX_POLICY_FILE_BYTES {
            return None;
        }
    } else if !meta.is_file() || meta.len() > MAX_POLICY_FILE_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_POLICY_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn pins_snapd_negative(content: &str) -> bool {
    parse_snapd_pin_priorities(content)
        .into_iter()
        .any(|prio| prio < 0)
}

fn explicitly_allows_snapd(content: &str) -> bool {
    let prios = parse_snapd_pin_priorities(content);
    !prios.is_empty() && prios.iter().all(|&p| p >= 0)
}

fn parse_snapd_pin_priorities(content: &str) -> Vec<i32> {
    let mut prios = Vec::new();
    let mut stanza_targets_snapd = false;
    let mut stanza_prio: Option<i32> = None;

    let flush = |targets_snapd: &mut bool, prio: &mut Option<i32>, out: &mut Vec<i32>| {
        if *targets_snapd
            && let Some(p) = *prio
        {
            out.push(p);
        }
        *targets_snapd = false;
        *prio = None;
    };

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() {
            flush(&mut stanza_targets_snapd, &mut stanza_prio, &mut prios);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "package" {
                if val
                    .split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("snapd"))
                {
                    stanza_targets_snapd = true;
                }
            } else if key == "pin-priority"
                && let Ok(p) = val.parse::<i32>()
            {
                stanza_prio = Some(p);
            }
        }
    }
    flush(&mut stanza_targets_snapd, &mut stanza_prio, &mut prios);
    prios
}

/// Runs `snap refresh --list`, staying completely quiet (`SnapCheck::NotInstalled`) when
/// `/etc/apt/preferences.d/nosnap.pref` blocks Snap by distribution policy (e.g. Linux Mint).
pub fn updates_for_root(root: &SysRoot, runner: &dyn CommandRunner) -> SnapCheck {
    if is_nosnap_pinned(root) {
        return SnapCheck::NotInstalled;
    }
    updates_raw(runner)
}

/// Runs `snap refresh --list`.
///
/// On live hosts where Linux Mint's `/etc/apt/preferences.d/nosnap.pref` blocks `snapd`, returns
/// [`SnapCheck::NotInstalled`] quietly without spawning `snap`.
pub fn updates(runner: &dyn CommandRunner) -> SnapCheck {
    #[cfg(not(test))]
    {
        if is_nosnap_pinned(&SysRoot::real()) {
            return SnapCheck::NotInstalled;
        }
    }
    updates_raw(runner)
}

fn updates_raw(runner: &dyn CommandRunner) -> SnapCheck {
    let out = match runner.run(&list_cmd()) {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SnapCheck::NotInstalled,
        Err(e) => return SnapCheck::Failed(format!("snap could not run: {e}")),
    };
    if out.timed_out {
        return SnapCheck::Failed("snap timed out".into());
    }
    if !out.success() {
        let first = out.stderr_text().lines().next().unwrap_or("").to_owned();
        return SnapCheck::Failed(match out.code {
            Some(c) if first.is_empty() => format!("snap exited with code {c}"),
            Some(c) => format!("snap exited with code {c}: {first}"),
            None => "snap was stopped by a signal".into(),
        });
    }
    SnapCheck::Ok(names_as_1_0_read_them(&out.stdout_text()))
}

/// 1.0's reading: skip the first line, take the first field of every other line. Any name that is
/// not a plausible snap name (lower-case letters, digits, `-`) makes the whole list empty.
fn names_as_1_0_read_them(text: &str) -> Vec<String> {
    let names: Vec<&str> = text
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    if names.iter().all(|n| plausible(n)) {
        names.into_iter().map(str::to_owned).collect()
    } else {
        Vec::new()
    }
}

fn plausible(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::{FakeRunner, fixtures::SID_CONTAINER};

    #[test]
    fn the_container_has_no_snap() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("runner");
        assert_eq!(updates(&fake), SnapCheck::NotInstalled);
        let calls = fake.calls_to("snap");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].argv[1..], ["refresh", "--list"]);
    }

    /// Test runner returning fixed stdout, stderr, and exit code for `snap refresh --list`.
    struct Says(&'static str, &'static str, Option<i32>);
    impl CommandRunner for Says {
        fn run(&self, _: &Cmd) -> std::io::Result<Output> {
            Ok(Output {
                code: self.2,
                stdout: self.0.as_bytes().to_vec(),
                stderr: self.1.as_bytes().to_vec(),
                timed_out: self.2.is_none(),
            })
        }
    }

    #[test]
    fn exit_0_returns_ok_with_parsed_names() {
        assert_eq!(
            updates(&Says("heading\nfirefox 1 2\ncore22 3 4\n", "", Some(0))),
            SnapCheck::Ok(vec!["firefox".into(), "core22".into()])
        );
        assert_eq!(updates(&Says("", "", Some(0))), SnapCheck::Ok(vec![]));
        // Not even 1.0's shape: no names rather than wrong ones.
        assert_eq!(
            updates(&Says("heading\nSome Sentence here\n", "", Some(0))),
            SnapCheck::Ok(vec![])
        );
    }

    #[test]
    fn parses_live_kubuntu_snap_refresh_list_output() {
        let live = "\
Name     Version    Rev   Size    Publisher   Notes
core22   20261106   3177  77.6MB  canonical✓  base
firefox  161.0.1-1  9303  312MB   mozilla✓    -
";
        assert_eq!(
            updates(&Says(live, "", Some(0))),
            SnapCheck::Ok(vec!["core22".into(), "firefox".into()])
        );
        assert_eq!(updates(&Says("", "", Some(0))), SnapCheck::Ok(vec![]));
    }

    #[test]
    fn exit_codes_and_time_outs_fail() {
        assert!(matches!(
            updates(&Says("", "error: something\n", Some(1))),
            SnapCheck::Failed(m) if m.contains("code 1") && m.contains("error: something")
        ));
        assert!(matches!(updates(&Says("", "", None)), SnapCheck::Failed(_)));
    }
}
