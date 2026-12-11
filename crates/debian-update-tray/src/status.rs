//! `status.json` (schema v2 and 1.0 fallback) -> what the tray shows.
//!
//! Production enforces [`Trust::Root`]: regular file, not a symlink, owned by root, not writable by
//! group or others, and at most [`MAX_BYTES`] (4 MiB). Any file that fails that, is too big, or is
//! not a JSON object becomes [`Snapshot::Unusable`]: the tray then never says "up to date".

use debian_update_core::status::{CheckState, StatusView};
use serde_json::Value;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Legacy root-owned status file path (1.0 compatibility fallback).
pub const DEFAULT_PATH: &str = "/var/cache/debian-update/status.json";

/// The standard place of the running boot id.
pub const BOOT_ID_FILE: &str = "/proc/sys/kernel/random/boot_id";

/// The standard place of system uptime seconds.
pub const UPTIME_FILE: &str = "/proc/uptime";

/// Maximum status file size accepted by the tray (4 MiB).
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Whose files are accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Unprivileged user checker: regular file, not symlink, owned by the current user (`uid == geteuid`),
    /// not writable by group or others (`mode & 0o022 == 0`).
    CurrentUser,
    /// Legacy root checker: regular file, not symlink, owned by root, not writable by group or others.
    Root,
    /// Dev builds with `--status-file`: regular file, not symlink, not world-writable.
    Any,
}

/// The default status file location: persistent per-user `$XDG_CACHE_HOME/debian-update/status.json`
/// (fallback `$HOME/.cache/debian-update/status.json`, else legacy [`DEFAULT_PATH`]).
pub fn default_path() -> PathBuf {
    debian_update_core::apt::user_status_path().unwrap_or_else(|| PathBuf::from(DEFAULT_PATH))
}

fn current_uid() -> Option<u32> {
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// `(mtime seconds, nanoseconds, length)` of the file, used to notice changes cheaply.
pub type Fingerprint = Option<(i64, i64, u64)>;

/// Fingerprint of `path` (`None` when it does not exist). Does not follow a link.
pub fn fingerprint(path: &Path) -> Fingerprint {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.mtime(), m.mtime_nsec(), m.len()))
}

/// What the file looked like when it was read.
#[derive(Clone, Debug, PartialEq)]
pub enum Snapshot {
    /// No file (fresh install: the first check has not run).
    Missing,
    /// There is a file the tray does not accept or cannot parse.
    Unusable(String),
    /// A usable status.
    Data(Box<Summary>),
}

/// `checks.<part>.state` as far as the tray cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartState {
    /// Absent (1.0 file) or `ok`, `skipped`, `not_installed`.
    Fine,
    /// `failed` or `unknown`.
    Bad,
}

/// What the tray needs from one `status.json` document (v2 or 1.0).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    /// Schema version (1 for 1.0 files without `schema_version`).
    pub schema_version: u32,
    /// `apt_updates`.
    pub apt: Vec<String>,
    /// `flatpak_updates`.
    pub flatpak: Vec<String>,
    /// `snap_updates`.
    pub snap: Vec<String>,
    /// `apt.kept_back` (v2).
    pub kept_back: Vec<String>,
    /// `apt.held` (v2).
    pub held: Vec<String>,
    /// `dpkg.interrupted == true` (v2).
    pub dpkg_interrupted: bool,
    /// `dpkg.locked == true` (v2).
    pub dpkg_locked: bool,
    /// Legacy `error == true`.
    pub error: bool,
    /// `error` or a bad `checks.apt` / `checks.flatpak` / `checks.snap` / `checks.held`.
    pub check_failed: bool,
    /// Legacy/optional `nvidia_gl_mismatch`.
    pub nvidia_gl_mismatch: bool,
    /// `nvidia_driver_version`.
    pub nvidia_driver_version: String,
    /// `reboot_required == true`.
    pub reboot_required: bool,
    /// `reboot_packages` (v2).
    pub reboot_packages: Vec<String>,
    /// `reboot_required` is `null` or `checks.reboot` is bad.
    pub reboot_unknown: bool,
    /// `secure_boot.state` (`enabled`, `disabled`, `unknown`, or empty).
    pub secure_boot: String,
    /// Optional `boot_id` if present.
    pub boot_id: String,
    /// `last_check_ts` (seconds since the epoch).
    pub last_check_ts: Option<f64>,
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn part(view: &StatusView, name: &str) -> PartState {
    if view.schema_version < 2 && view.checks.is_empty() {
        return PartState::Fine;
    }
    match (name, view.checks.get(name).copied()) {
        // Snap is optional; an older cached `unknown` state must not alarm the tray as failed.
        ("snap", Some(CheckState::Unknown)) => PartState::Fine,
        (_, Some(CheckState::Failed | CheckState::Unknown)) => PartState::Bad,
        _ => PartState::Fine,
    }
}

impl Summary {
    /// Reads the keys from a validated JSON object + [`StatusView`].
    pub fn from_doc(doc: &Value, view: &StatusView) -> Summary {
        let error = doc["error"].as_bool() == Some(true);
        let check_failed = error
            || part(view, "apt") == PartState::Bad
            || part(view, "flatpak") == PartState::Bad
            || part(view, "snap") == PartState::Bad
            || part(view, "held") == PartState::Bad;
        let reboot_unknown = (doc.get("reboot_required").is_some()
            && doc["reboot_required"].is_null())
            || part(view, "reboot") == PartState::Bad;
        let secure_boot = doc["secure_boot"]["state"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_owned();
        Summary {
            schema_version: view.schema_version,
            apt: view.apt_updates.clone(),
            flatpak: view.flatpak_updates.clone(),
            snap: view.snap_updates.clone(),
            kept_back: view.kept_back.clone(),
            held: view.held.clone(),
            dpkg_interrupted: doc["dpkg"]["interrupted"].as_bool() == Some(true),
            dpkg_locked: doc["dpkg"]["locked"].as_bool() == Some(true),
            error,
            check_failed,
            nvidia_gl_mismatch: doc["nvidia_gl_mismatch"].as_bool() == Some(true),
            nvidia_driver_version: doc["nvidia_driver_version"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_owned(),
            reboot_required: view.reboot_required == Some(true),
            reboot_packages: strings(&doc["reboot_packages"]),
            reboot_unknown,
            secure_boot,
            boot_id: doc["boot_id"].as_str().unwrap_or("").trim().to_owned(),
            last_check_ts: doc["last_check_ts"].as_f64().filter(|t| *t > 0.0),
        }
    }

    /// Pending updates (`apt_updates + flatpak_updates + snap_updates`).
    pub fn count(&self) -> u64 {
        (self.apt.len() + self.flatpak.len() + self.snap.len()) as u64
    }

    /// Combined deduplicated list of `apt.kept_back` and `apt.held`.
    pub fn held_back(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.kept_back.len() + self.held.len());
        for pkg in self.kept_back.iter().chain(self.held.iter()) {
            let trimmed = pkg.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
        out
    }

    /// Whether a reboot is pending right now.
    ///
    /// When `boot_id` is present, it must match `current_boot_id`. When `boot_id` is absent
    /// (legacy status files), if both `last_check_ts` and `boot_started_ts` are known and
    /// `last_check_ts` predates the current boot, the stale pre-reboot flag is ignored.
    pub fn reboot_pending_at(&self, current_boot_id: &str, boot_started_ts: Option<f64>) -> bool {
        if !self.reboot_required {
            return false;
        }
        if !self.boot_id.is_empty() {
            return !current_boot_id.is_empty() && self.boot_id == current_boot_id;
        }
        if let (Some(check_ts), Some(boot_ts)) = (self.last_check_ts, boot_started_ts)
            && check_ts + 2.0 < boot_ts
        {
            return false;
        }
        true
    }

    /// Whether a reboot is pending right now without a boot-time fallback check.
    pub fn reboot_pending(&self, current_boot_id: &str) -> bool {
        self.reboot_pending_at(current_boot_id, None)
    }

    /// Whether the reboot answer is unknown right now.
    pub fn reboot_unknown_now(&self, current_boot_id: &str) -> bool {
        self.reboot_unknown
            || (self.reboot_required && !self.boot_id.is_empty() && current_boot_id.is_empty())
    }
}

/// Parses text into a [`Snapshot`] (`Data` or `Unusable`).
pub fn parse(text: &str) -> Snapshot {
    let view = match StatusView::parse(text) {
        Ok(v) => v,
        Err(e) => return Snapshot::Unusable(e),
    };
    match serde_json::from_str::<Value>(text) {
        Ok(v @ Value::Object(_)) => Snapshot::Data(Box::new(Summary::from_doc(&v, &view))),
        Ok(_) => Snapshot::Unusable("not a JSON object".to_owned()),
        Err(e) => Snapshot::Unusable(e.to_string()),
    }
}

/// Reads `path` if it is a file the tray trusts.
pub fn read(path: &Path, trust: Trust) -> Snapshot {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Snapshot::Missing,
        Err(e) => return Snapshot::Unusable(e.to_string()),
    };
    if !meta.file_type().is_file() {
        return Snapshot::Unusable("not a regular file".to_owned());
    }
    if meta.len() > MAX_BYTES {
        return Snapshot::Unusable("file too big".to_owned());
    }
    match trust {
        Trust::CurrentUser => {
            let expected = current_uid();
            if expected.is_none_or(|u| meta.uid() != u) || meta.mode() & 0o022 != 0 {
                return Snapshot::Unusable(
                    "not owned by current user or writable by others".to_owned(),
                );
            }
        }
        Trust::Root if meta.uid() != 0 || meta.mode() & 0o022 != 0 => {
            return Snapshot::Unusable("not owned by root or writable by others".to_owned());
        }
        Trust::Any if meta.mode() & 0o002 != 0 => {
            return Snapshot::Unusable("writable by everyone".to_owned());
        }
        _ => {}
    }
    match std::fs::read_to_string(path) {
        Ok(t) => parse(&t),
        Err(e) => Snapshot::Unusable(e.to_string()),
    }
}

/// Reads `primary` and optional `fallback`, returning whichever readable snapshot has the newer
/// `last_check_ts`.
pub fn read_best(primary: &Path, primary_trust: Trust, fallback: Option<(&Path, Trust)>) -> Snapshot {
    let primary_snap = read(primary, primary_trust);
    let Some((fb_path, fb_trust)) = fallback else {
        return primary_snap;
    };
    let fb_snap = read(fb_path, fb_trust);
    match (primary_snap, fb_snap) {
        (Snapshot::Data(a), Snapshot::Data(b)) => {
            if b.last_check_ts.unwrap_or(0.0) > a.last_check_ts.unwrap_or(0.0) {
                Snapshot::Data(b)
            } else {
                Snapshot::Data(a)
            }
        }
        (Snapshot::Data(a), _) => Snapshot::Data(a),
        (_, Snapshot::Data(b)) => Snapshot::Data(b),
        (Snapshot::Missing, Snapshot::Unusable(e)) => Snapshot::Unusable(e),
        (p, _) => p,
    }
}

/// The boot id of the running system (empty when unreadable).
pub fn current_boot_id(file: &Path) -> String {
    std::fs::read_to_string(file)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Approximate epoch timestamp when the current boot started, derived from `/proc/uptime`.
pub fn boot_started_ts(uptime_file: &Path, now: f64) -> Option<f64> {
    let raw = std::fs::read_to_string(uptime_file).ok()?;
    let uptime_secs: f64 = raw.split_whitespace().next()?.parse().ok()?;
    if uptime_secs.is_finite() && uptime_secs >= 0.0 && now > uptime_secs {
        Some(now - uptime_secs)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn summary(v: Value) -> Summary {
        match parse(&v.to_string()) {
            Snapshot::Data(s) => *s,
            other => panic!("expected Data, got {other:?}"),
        }
    }

    #[test]
    fn counts_apt_flatpak_and_snap_and_extracts_v2_fields() {
        let s = summary(json!({
            "schema_version": 2,
            "apt_updates": ["bash", "dash"],
            "flatpak_updates": ["org.example.App//stable"],
            "snap_updates": ["firefox"],
            "apt": {
                "kept_back": ["libsystemd0", "bash"],
                "held": ["bash", "linux-image-amd64"]
            },
            "dpkg": { "interrupted": true, "locked": false },
            "reboot_required": true,
            "reboot_packages": ["linux-image-amd64"],
            "secure_boot": { "state": "enabled", "warnings": [] },
            "nvidia_driver_version": "620.73.04",
            "last_check_ts": 1_795_274_407,
            "checks": {
                "apt": { "state": "ok" },
                "flatpak": { "state": "ok" },
                "snap": { "state": "ok" },
                "held": { "state": "ok" },
                "reboot": { "state": "ok" }
            }
        }));
        assert_eq!(s.schema_version, 2);
        assert_eq!(s.count(), 4);
        assert!(!s.check_failed);
        assert_eq!(s.held_back(), ["libsystemd0", "bash", "linux-image-amd64"]);
        assert!(s.dpkg_interrupted);
        assert!(!s.dpkg_locked);
        assert!(s.reboot_required);
        assert_eq!(s.reboot_packages, ["linux-image-amd64"]);
        assert_eq!(s.secure_boot, "enabled");
        assert_eq!(s.nvidia_driver_version, "620.73.04");
        assert_eq!(s.last_check_ts, Some(1_795_274_407.0));
    }

    #[test]
    fn reads_1_0_fallback_without_checks_as_not_failed() {
        let legacy = json!({
            "apt_updates": ["bash", "dash"],
            "flatpak_updates": [],
            "snap_updates": [],
            "snap_installed": false,
            "reboot_required": false,
            "nvidia_driver_version": "",
            "secure_boot": { "state": "disabled", "warnings": [] },
            "last_check_ts": 1_795_281_690
        });
        let s = summary(legacy);
        assert_eq!(s.schema_version, 1);
        assert_eq!(s.count(), 2);
        assert!(!s.check_failed);
    }

    #[test]
    fn failed_or_unknown_v2_checks_never_appear_up_to_date() {
        for part in ["apt", "flatpak", "held"] {
            for state in ["failed", "unknown"] {
                let s = summary(json!({
                    "schema_version": 2,
                    "checks": { part: { "state": state } }
                }));
                assert!(s.check_failed, "{part}.{state}");
            }
        }
        let snap_failed = summary(json!({
            "schema_version": 2,
            "checks": { "snap": { "state": "failed" } }
        }));
        assert!(snap_failed.check_failed);

        let fine = summary(json!({
            "schema_version": 2,
            "checks": {
                "apt": { "state": "ok" },
                "apt_refresh": { "state": "skipped" },
                "flatpak": { "state": "not_installed" },
                "snap": { "state": "not_installed" },
                "held": { "state": "ok" },
                "nvidia": { "state": "skipped" }
            }
        }));
        assert!(!fine.check_failed);
    }

    #[test]
    fn optional_snap_unknown_does_not_mark_check_failed() {
        let s = summary(json!({
            "schema_version": 2,
            "checks": {
                "apt": { "state": "ok" },
                "flatpak": { "state": "not_installed" },
                "snap": { "state": "unknown" },
                "held": { "state": "ok" },
                "reboot": { "state": "ok" }
            }
        }));
        assert!(!s.check_failed);
    }

    #[test]
    fn reboot_null_or_failed_probe_is_unknown() {
        assert!(summary(json!({"reboot_required": null})).reboot_unknown);
        assert!(
            summary(json!({"schema_version": 2, "checks": {"reboot": {"state": "failed"}}}))
                .reboot_unknown
        );
        assert!(!summary(json!({"reboot_required": false})).reboot_unknown);
        assert!(!summary(json!({})).reboot_unknown);
    }

    #[test]
    fn reboot_works_with_or_without_boot_id() {
        let no_id = summary(json!({"reboot_required": true}));
        assert!(no_id.reboot_pending("boot-1"));
        assert!(!no_id.reboot_unknown_now("boot-1"));

        let matching = summary(json!({"reboot_required": true, "boot_id": "boot-1"}));
        assert!(matching.reboot_pending("boot-1"));
        assert!(!matching.reboot_pending("boot-2"));
        assert!(!matching.reboot_pending(""));
        assert!(matching.reboot_unknown_now(""));
    }

    #[test]
    fn junk_is_unusable() {
        assert!(matches!(parse("not json"), Snapshot::Unusable(_)));
        assert!(matches!(parse("[1,2]"), Snapshot::Unusable(_)));
        assert!(matches!(parse("{}"), Snapshot::Data(_)));
        let s = summary(json!({"apt_updates": "many", "error": "yes", "last_check_ts": "x"}));
        assert_eq!(s.count(), 0);
        assert!(!s.error);
    }

    #[test]
    fn missing_file_is_missing_and_symlink_is_refused() {
        let d = TempDir::new("du-tray-status-link").expect("dir");
        assert_eq!(
            read(&d.path().join("status.json"), Trust::Any),
            Snapshot::Missing
        );
        let real = d.path().join("real.json");
        std::fs::write(&real, "{}").expect("w");
        let link = d.path().join("status.json");
        std::os::unix::fs::symlink(&real, &link).expect("link");
        assert!(matches!(read(&link, Trust::Any), Snapshot::Unusable(_)));
    }

    #[test]
    fn trust_root_refuses_non_root_and_writable_files() {
        let d = TempDir::new("du-tray-status-trust").expect("dir");
        let f = d.path().join("status.json");
        std::fs::write(&f, "{}").expect("w");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        if nix::unistd::geteuid().as_raw() != 0 {
            assert!(matches!(read(&f, Trust::Root), Snapshot::Unusable(_)));
        }
        assert!(matches!(read(&f, Trust::Any), Snapshot::Data(_)));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        assert!(matches!(read(&f, Trust::Any), Snapshot::Unusable(_)));
        assert!(matches!(read(&f, Trust::Root), Snapshot::Unusable(_)));
    }

    #[test]
    fn oversized_files_are_refused() {
        let d = TempDir::new("du-tray-status-big").expect("dir");
        let f = d.path().join("status.json");
        std::fs::write(&f, vec![b' '; (MAX_BYTES + 1) as usize]).expect("w");
        assert!(matches!(read(&f, Trust::Any), Snapshot::Unusable(_)));
    }

    #[test]
    fn fingerprint_changes_with_file() {
        let d = TempDir::new("du-tray-status-fp").expect("dir");
        let f = d.path().join("status.json");
        assert_eq!(fingerprint(&f), None);
        std::fs::write(&f, "{}").expect("w");
        let a = fingerprint(&f);
        assert!(a.is_some());
        std::fs::write(&f, "{\"a\":1}").expect("w");
        assert_ne!(fingerprint(&f), a);
    }

    #[test]
    fn read_best_prefers_fresher_status_file() {
        let d = TempDir::new("du-tray-best").expect("dir");
        let primary = d.path().join("user.json");
        let fallback = d.path().join("system.json");

        std::fs::write(&fallback, r#"{"last_check_ts": 200, "apt_updates": ["bash"]}"#)
            .expect("w fb");
        match read_best(&primary, Trust::Any, Some((&fallback, Trust::Any))) {
            Snapshot::Data(s) => assert_eq!(s.apt, ["bash"]),
            other => panic!("expected Data from fallback when primary missing, got {other:?}"),
        }

        std::fs::write(
            &primary,
            r#"{"last_check_ts": 100, "apt_updates": [], "reboot_required": true}"#,
        )
        .expect("w old primary");
        match read_best(&primary, Trust::Any, Some((&fallback, Trust::Any))) {
            Snapshot::Data(s) => {
                assert_eq!(s.last_check_ts, Some(200.0));
                assert!(!s.reboot_required);
            }
            other => panic!("expected newer fallback Data, got {other:?}"),
        }

        std::fs::write(&primary, r#"{"last_check_ts": 300, "apt_updates": ["curl"]}"#)
            .expect("w newer primary");
        match read_best(&primary, Trust::Any, Some((&fallback, Trust::Any))) {
            Snapshot::Data(s) => {
                assert_eq!(s.last_check_ts, Some(300.0));
                assert_eq!(s.apt, ["curl"]);
            }
            other => panic!("expected newer primary Data, got {other:?}"),
        }
    }

    #[test]
    fn reboot_pending_at_clears_preboot_flag_and_mismatched_boot_id() {
        let d = TempDir::new("du-tray-uptime").expect("dir");
        let uptime = d.path().join("uptime");
        std::fs::write(&uptime, "100.5 200.0\n").expect("w uptime");
        let boot_ts = boot_started_ts(&uptime, 1000.0);
        assert_eq!(boot_ts, Some(899.5));

        let pre_boot = summary(json!({"reboot_required": true, "last_check_ts": 800}));
        assert!(!pre_boot.reboot_pending_at("boot-2", boot_ts));

        let post_boot = summary(json!({"reboot_required": true, "last_check_ts": 910}));
        assert!(post_boot.reboot_pending_at("boot-2", boot_ts));

        let mismatched_id = summary(json!({
            "reboot_required": true,
            "last_check_ts": 910,
            "boot_id": "boot-1"
        }));
        assert!(!mismatched_id.reboot_pending_at("boot-2", boot_ts));
    }
}
