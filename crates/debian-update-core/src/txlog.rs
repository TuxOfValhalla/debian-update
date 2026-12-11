//! Transaction history, optional snapshot detection, downgrade planning, read-only repair
//! assessment, and package list backups (D21, D21a, D63).
//!
//! * **D21** ([`detect_snapshots`], [`should_skip_our_snapshot`]): detects an existing Debian
//!   apt snapper hook (`/etc/apt/apt.conf.d/80snapper` or `*snapper*`) so we never create double
//!   snapshots, checks `/etc/snapper/configs/root`, and otherwise inspects `/proc/mounts` (or
//!   `/etc/mtab`) for the `/` filesystem type without ever assuming snapshots exist on ext4.
//! * **D21a** ([`TransactionRecord`], [`append_record`], [`load_history`],
//!   [`plan_single_downgrade`], [`assess_repair`]): JSONL transaction log persisted in an explicit
//!   state directory (`0700` dir, `0600` file, symlinks refused), pure single-package downgrade
//!   command preview, and strictly read-only repair assessment that refuses auto-repair whenever
//!   `apt-get -s --fix-broken install` would remove any package.
//! * **D63** ([`PackageListBackup`], [`capture_package_list`], [`save_package_list`]): read-only
//!   package list capture (`apt-mark showmanual`, `apt-mark showhold`, best-effort system Flatpaks)
//!   with atomic `0600` persistence.

use crate::apt;
use crate::debver;
use crate::dpkg;
use crate::flatpak;
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use serde_json::{Value, json};
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// File name of the JSONL transaction log inside the state directory.
pub const TXLOG_FILE: &str = "transactions.jsonl";

/// Mode of the state and backup directories (`rwx------`).
pub const STATE_DIR_MODE: u32 = 0o700;

/// Mode of persisted transaction logs and package list backups (`rw-------`).
pub const FILE_MODE: u32 = 0o600;

/// Mode of the shared state directory (`rwxr-xr-x`) readable by the unprivileged GUI.
pub const SHARED_DIR_MODE: u32 = 0o755;

/// Mode of the shared transaction log (`rw-r--r--`) readable by the unprivileged GUI.
pub const SHARED_FILE_MODE: u32 = 0o644;

/// Standard Debian APT history log path under a [`SysRoot`].
pub const APT_HISTORY_LOG: &str = "/var/log/apt/history.log";

/// Maximum timestamp skew (in seconds) when deduplicating `txlog` and APT history records.
const DEDUP_WINDOW_SECS: i64 = 15;

/// Upper bound on bytes read from `transactions.jsonl` (16 MiB).
pub const MAX_LOG_READ: u64 = 16 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// D21: Snapshot presence detection
// ---------------------------------------------------------------------------

/// Whether snapshot tooling is already wired into apt or configured on the system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotPresence {
    /// An external apt hook (such as `80snapper`) already takes snapshots around apt runs.
    ExternalAptHook { hook_path: PathBuf },
    /// Snapper has a `root` configuration, with no external apt hook found.
    SnapperConfigured { config_path: PathBuf },
    /// No snapshot hook or snapper root configuration was found.
    None { root_fs: Option<String> },
}

/// Detects existing snapshot hooks or snapper configuration under `root` without modifying
/// anything.
pub fn detect_snapshots(root: &SysRoot) -> SnapshotPresence {
    if let Some(hook_path) = find_snapper_apt_hook(root) {
        return SnapshotPresence::ExternalAptHook { hook_path };
    }
    let snapper_root = Path::new("/etc/snapper/configs/root");
    if std::fs::metadata(root.path(snapper_root)).is_ok_and(|m| m.is_file()) {
        return SnapshotPresence::SnapperConfigured {
            config_path: snapper_root.to_path_buf(),
        };
    }
    let root_fs = detect_root_fs(root);
    SnapshotPresence::None { root_fs }
}

/// Returns `true` when we must skip creating our own snapshot (either an external apt hook
/// already handles snapshots, or no snapshot backend is configured).
pub fn should_skip_our_snapshot(p: &SnapshotPresence) -> bool {
    matches!(
        p,
        SnapshotPresence::ExternalAptHook { .. } | SnapshotPresence::None { .. }
    )
}

fn find_snapper_apt_hook(root: &SysRoot) -> Option<PathBuf> {
    let conf_dir = Path::new("/etc/apt/apt.conf.d");
    let entries = std::fs::read_dir(root.path(conf_dir)).ok()?;
    let mut matches: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if is_ignored_apt_conf_name(name_str) {
            continue;
        }
        if !name_str.to_ascii_lowercase().contains("snapper") {
            continue;
        }
        if entry.metadata().is_ok_and(|m| m.is_file()) {
            matches.push(name_str.to_owned());
        }
    }
    matches.sort();
    if matches.iter().any(|n| n == "80snapper") {
        return Some(conf_dir.join("80snapper"));
    }
    matches.into_iter().next().map(|n| conf_dir.join(n))
}

fn is_ignored_apt_conf_name(name: &str) -> bool {
    name.starts_with('.')
        || name.ends_with('~')
        || name.ends_with(".disabled")
        || name.ends_with(".dpkg-old")
        || name.ends_with(".dpkg-dist")
        || name.ends_with(".dpkg-bak")
        || name.ends_with(".ucf-old")
        || name.ends_with(".ucf-dist")
}

fn detect_root_fs(root: &SysRoot) -> Option<String> {
    let text = std::fs::read_to_string(root.path("/proc/mounts"))
        .or_else(|_| std::fs::read_to_string(root.path("/etc/mtab")))
        .ok()?;
    parse_root_fs(&text)
}

fn parse_root_fs(mounts: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    let mut real_fs: Option<String> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _source = fields.next()?;
        let Some(mountpoint) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };
        if mountpoint == "/" {
            if fstype == "rootfs" {
                fallback = Some(fstype.to_owned());
            } else {
                real_fs = Some(fstype.to_owned());
            }
        }
    }
    real_fs.or(fallback)
}

// ---------------------------------------------------------------------------
// D21a: Transaction history, single-package downgrade planner, safe repair
// ---------------------------------------------------------------------------

/// Lifecycle state of a recorded package transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    Planned,
    Running,
    Succeeded,
    Interrupted,
    Failed,
}

impl TxStatus {
    fn as_str(self) -> &'static str {
        match self {
            TxStatus::Planned => "planned",
            TxStatus::Running => "running",
            TxStatus::Succeeded => "succeeded",
            TxStatus::Interrupted => "interrupted",
            TxStatus::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "planned" => Ok(TxStatus::Planned),
            "running" => Ok(TxStatus::Running),
            "succeeded" => Ok(TxStatus::Succeeded),
            "interrupted" => Ok(TxStatus::Interrupted),
            "failed" => Ok(TxStatus::Failed),
            other => Err(format!("unknown transaction status: {other:?}")),
        }
    }
}

/// What happened to one package in a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaKind {
    Upgrade,
    Install,
    Remove,
    Purge,
    Downgrade,
    Reinstall,
}

impl DeltaKind {
    fn as_str(self) -> &'static str {
        match self {
            DeltaKind::Upgrade => "upgrade",
            DeltaKind::Install => "install",
            DeltaKind::Remove => "remove",
            DeltaKind::Purge => "purge",
            DeltaKind::Downgrade => "downgrade",
            DeltaKind::Reinstall => "reinstall",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "upgrade" => Ok(DeltaKind::Upgrade),
            "install" => Ok(DeltaKind::Install),
            "remove" => Ok(DeltaKind::Remove),
            "purge" => Ok(DeltaKind::Purge),
            "downgrade" => Ok(DeltaKind::Downgrade),
            "reinstall" => Ok(DeltaKind::Reinstall),
            other => Err(format!("unknown package delta kind: {other:?}")),
        }
    }
}

/// One package version change inside a [`TransactionRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageDelta {
    pub name: String,
    pub arch: Option<String>,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub kind: DeltaKind,
}

/// One recorded apt/dpkg transaction (stored as one JSONL line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionRecord {
    pub id: String,
    pub started_utc: String,
    pub finished_utc: Option<String>,
    pub status: TxStatus,
    pub snapshot_note: String,
    pub deltas: Vec<PackageDelta>,
}

impl TransactionRecord {
    /// Builds a `Planned` transaction record from a parsed `apt-get -s` simulation.
    pub fn from_simulation(
        id: &str,
        started_utc: &str,
        snapshot_note: &str,
        sim: &apt::Simulation,
    ) -> Self {
        let mut deltas = Vec::with_capacity(sim.changes.len() + sim.removals.len());
        for change in &sim.changes {
            let kind = match change.kind() {
                apt::ChangeKind::New => DeltaKind::Install,
                apt::ChangeKind::Upgrade | apt::ChangeKind::Unknown => DeltaKind::Upgrade,
                apt::ChangeKind::Downgrade => DeltaKind::Downgrade,
                apt::ChangeKind::Reinstall => DeltaKind::Reinstall,
            };
            deltas.push(PackageDelta {
                name: change.name.clone(),
                arch: change.arch.clone(),
                old_version: change.old.clone(),
                new_version: Some(change.new.clone()),
                kind,
            });
        }
        for rem in &sim.removals {
            deltas.push(PackageDelta {
                name: rem.name.clone(),
                arch: None,
                old_version: rem.version.clone(),
                new_version: None,
                kind: if rem.purge {
                    DeltaKind::Purge
                } else {
                    DeltaKind::Remove
                },
            });
        }
        TransactionRecord {
            id: id.to_owned(),
            started_utc: started_utc.to_owned(),
            finished_utc: None,
            status: TxStatus::Planned,
            snapshot_note: snapshot_note.to_owned(),
            deltas,
        }
    }

    /// Serialises this record as a single compact JSON line (without trailing newline).
    pub fn to_json_line(&self) -> String {
        let deltas: Vec<Value> = self
            .deltas
            .iter()
            .map(|d| {
                json!({
                    "name": d.name,
                    "arch": d.arch,
                    "old_version": d.old_version,
                    "new_version": d.new_version,
                    "kind": d.kind.as_str(),
                })
            })
            .collect();
        json!({
            "id": self.id,
            "started_utc": self.started_utc,
            "finished_utc": self.finished_utc,
            "status": self.status.as_str(),
            "snapshot_note": self.snapshot_note,
            "deltas": deltas,
        })
        .to_string()
    }

    /// Parses one JSONL line into a [`TransactionRecord`].
    pub fn from_json_line(line: &str) -> Result<Self, String> {
        let val: Value =
            serde_json::from_str(line).map_err(|e| format!("invalid transaction JSON: {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "transaction record must be a JSON object".to_owned())?;

        let id = req_str(obj, "id")?;
        let started_utc = req_str(obj, "started_utc")?;
        let finished_utc = opt_str(obj, "finished_utc")?;
        let status = TxStatus::parse(&req_str(obj, "status")?)?;
        let snapshot_note = req_str(obj, "snapshot_note")?;

        let deltas_arr = obj
            .get("deltas")
            .and_then(Value::as_array)
            .ok_or_else(|| "missing or invalid 'deltas' array".to_owned())?;
        let mut deltas = Vec::with_capacity(deltas_arr.len());
        for entry in deltas_arr {
            let d_obj = entry
                .as_object()
                .ok_or_else(|| "package delta must be a JSON object".to_owned())?;
            deltas.push(PackageDelta {
                name: req_str(d_obj, "name")?,
                arch: opt_str(d_obj, "arch")?,
                old_version: opt_str(d_obj, "old_version")?,
                new_version: opt_str(d_obj, "new_version")?,
                kind: DeltaKind::parse(&req_str(d_obj, "kind")?)?,
            });
        }

        Ok(TransactionRecord {
            id,
            started_utc,
            finished_utc,
            status,
            snapshot_note,
            deltas,
        })
    }
}

fn req_str(obj: &serde_json::Map<String, Value>, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing or non-string field '{key}'"))
}

fn opt_str(obj: &serde_json::Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("field '{key}' must be a string or null")),
    }
}

fn ensure_dir_with_mode(dir: &Path, dir_mode: u32) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => Err(format!(
            "refusing to use symlinked directory: {}",
            dir.display()
        )),
        Ok(m) if !m.is_dir() => Err(format!("path is not a directory: {}", dir.display())),
        Ok(m) => {
            if m.permissions().mode() & 0o7777 != dir_mode {
                std::fs::set_permissions(dir, Permissions::from_mode(dir_mode))
                    .map_err(|e| format!("failed to set directory permissions: {e}"))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(dir_mode)
                .create(dir)
                .map_err(|e| format!("failed to create directory {}: {e}", dir.display()))?;
            std::fs::set_permissions(dir, Permissions::from_mode(dir_mode))
                .map_err(|e| format!("failed to set directory permissions: {e}"))?;
            Ok(())
        }
        Err(e) => Err(format!("failed to inspect {}: {e}", dir.display())),
    }
}

fn ensure_secure_dir(dir: &Path) -> Result<(), String> {
    ensure_dir_with_mode(dir, STATE_DIR_MODE)
}

fn refuse_symlink_file(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(format!(
            "refusing to use symlinked file: {}",
            path.display()
        )),
        Ok(m) if !m.is_file() => Err(format!("path is not a regular file: {}", path.display())),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed to inspect {}: {e}", path.display())),
    }
}

/// Appends `rec` as one JSONL line to `<state_dir>/transactions.jsonl`.
///
/// Creates `state_dir` with mode `0700` if needed, refuses symlinks on both `state_dir` and
/// `transactions.jsonl`, and enforces mode `0600` on the log file.
pub fn append_record(state_dir: &Path, rec: &TransactionRecord) -> Result<PathBuf, String> {
    ensure_secure_dir(state_dir)?;
    let path = state_dir.join(TXLOG_FILE);
    refuse_symlink_file(&path)?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(FILE_MODE)
        .open(&path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    file.set_permissions(Permissions::from_mode(FILE_MODE))
        .map_err(|e| format!("failed to set permissions on {}: {e}", path.display()))?;

    let mut line = rec.to_json_line();
    line.push('\n');
    file.write_all(line.as_bytes())
        .map_err(|e| format!("failed to write transaction record: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync transaction log: {e}"))?;
    Ok(path)
}

/// Appends `rec` as one JSONL line to `<state_dir>/transactions.jsonl` with world-readable
/// permissions (`0755` dir, `0644` file) so the unprivileged GUI can read transactions recorded by
/// `debian-update-helper`.
///
/// Refuses symlinks on both `state_dir` and `transactions.jsonl`, acquires an exclusive file lock
/// before appending, writes atomically in one buffer, and fsyncs before releasing the lock.
pub fn append_shared_record(state_dir: &Path, record: &TransactionRecord) -> Result<PathBuf, String> {
    ensure_dir_with_mode(state_dir, SHARED_DIR_MODE)?;
    let path = state_dir.join(TXLOG_FILE);
    refuse_symlink_file(&path)?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(SHARED_FILE_MODE)
        .open(&path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    file.set_permissions(Permissions::from_mode(SHARED_FILE_MODE))
        .map_err(|e| format!("failed to set permissions on {}: {e}", path.display()))?;
    file.lock()
        .map_err(|e| format!("failed to lock {}: {e}", path.display()))?;

    let mut line = record.to_json_line();
    line.push('\n');
    file.write_all(line.as_bytes())
        .map_err(|e| format!("failed to write transaction record: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync transaction log: {e}"))?;
    Ok(path)
}

/// Formats a Unix timestamp (seconds since 1970-01-01T00:00:00Z) as ISO-8601 UTC
/// (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Returns the current UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn now_utc_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_utc(secs)
}

/// Computes deterministic package deltas between two `dpkg::installed` snapshots.
pub fn diff_installed_packages(
    before: &[dpkg::Package],
    after: &[dpkg::Package],
) -> Vec<PackageDelta> {
    use std::collections::BTreeMap;

    let mut before_map: BTreeMap<(String, String), String> = BTreeMap::new();
    for pkg in before {
        if pkg.is_installed() {
            before_map.insert((pkg.name.clone(), pkg.arch.clone()), pkg.version.clone());
        }
    }

    let mut after_map: BTreeMap<(String, String), String> = BTreeMap::new();
    for pkg in after {
        if pkg.is_installed() {
            after_map.insert((pkg.name.clone(), pkg.arch.clone()), pkg.version.clone());
        }
    }

    let mut deltas = Vec::new();
    for ((name, arch), new_ver) in &after_map {
        let arch_opt = (!arch.is_empty()).then(|| arch.clone());
        match before_map.get(&(name.clone(), arch.clone())) {
            None => deltas.push(PackageDelta {
                name: name.clone(),
                arch: arch_opt,
                old_version: None,
                new_version: Some(new_ver.clone()),
                kind: DeltaKind::Install,
            }),
            Some(old_ver) if old_ver != new_ver => {
                let kind = match (
                    debver::DebVersion::parse(old_ver),
                    debver::DebVersion::parse(new_ver),
                ) {
                    (Some(o), Some(n)) if n < o => DeltaKind::Downgrade,
                    _ => DeltaKind::Upgrade,
                };
                deltas.push(PackageDelta {
                    name: name.clone(),
                    arch: arch_opt,
                    old_version: Some(old_ver.clone()),
                    new_version: Some(new_ver.clone()),
                    kind,
                });
            }
            Some(_) => {}
        }
    }

    for ((name, arch), old_ver) in &before_map {
        if !after_map.contains_key(&(name.clone(), arch.clone())) {
            let arch_opt = (!arch.is_empty()).then(|| arch.clone());
            deltas.push(PackageDelta {
                name: name.clone(),
                arch: arch_opt,
                old_version: Some(old_ver.clone()),
                new_version: None,
                kind: DeltaKind::Remove,
            });
        }
    }

    deltas.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.arch.cmp(&b.arch)));
    deltas
}

/// Converts days since 1970-01-01 into `(year, month, day)` using Howard Hinnant's civil calendar
/// algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// Converts `(year, month, day)` into days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Parses ISO-8601 (`2026-12-05T14:22:01Z`) or APT history (`2026-12-05  14:22:01`) timestamps
/// into Unix seconds.
fn parse_timestamp_secs(s: &str) -> Option<i64> {
    let trimmed = s.trim().trim_end_matches('Z');
    let (date_part, time_part) = if let Some((d, t)) = trimmed.split_once('T') {
        (d, t)
    } else {
        let mut parts = trimmed.split_whitespace();
        (parts.next()?, parts.next()?)
    };
    let mut d_it = date_part.split('-');
    let year: i64 = d_it.next()?.parse().ok()?;
    let month: u32 = d_it.next()?.parse().ok()?;
    let day: u32 = d_it.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let time_clean = time_part.split('.').next().unwrap_or(time_part);
    let mut t_it = time_clean.split(':');
    let hour: i64 = t_it.next()?.parse().ok()?;
    let min: i64 = t_it.next()?.parse().ok()?;
    let sec: i64 = t_it.next()?.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }

    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec.min(59))
}

fn normalize_apt_timestamp(raw: &str) -> Option<String> {
    let secs = parse_timestamp_secs(raw)?;
    if secs < 0 {
        return None;
    }
    Some(format_unix_utc(secs as u64))
}

/// Splits a comma-separated APT package list at top-level commas (outside parentheses).
fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let item = s[start..idx].trim();
                if !item.is_empty() {
                    items.push(item);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

fn parse_apt_package_list(raw: &str, kind: DeltaKind) -> Vec<PackageDelta> {
    let mut out = Vec::new();
    for item in split_top_level_commas(raw) {
        let (pkg_spec, ver_spec) = match item.find('(') {
            Some(open) => {
                let close = item.rfind(')').unwrap_or(item.len());
                let inside = if close > open + 1 {
                    item[open + 1..close].trim()
                } else {
                    ""
                };
                (item[..open].trim(), inside)
            }
            None => (item.trim(), ""),
        };
        if pkg_spec.is_empty() {
            continue;
        }
        let (name, arch) = match pkg_spec.split_once(':') {
            Some((n, a)) if !n.is_empty() && !a.is_empty() => (n.to_owned(), Some(a.to_owned())),
            _ => (pkg_spec.to_owned(), None),
        };

        let ver_parts: Vec<&str> = ver_spec
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("automatic"))
            .collect();

        let (old_version, new_version) = match kind {
            DeltaKind::Install => (None, ver_parts.first().map(|s| (*s).to_owned())),
            DeltaKind::Remove | DeltaKind::Purge => {
                (ver_parts.first().map(|s| (*s).to_owned()), None)
            }
            DeltaKind::Upgrade | DeltaKind::Downgrade => match ver_parts.as_slice() {
                [old, new, ..] => (Some((*old).to_owned()), Some((*new).to_owned())),
                [only] => (None, Some((*only).to_owned())),
                [] => (None, None),
            },
            DeltaKind::Reinstall => match ver_parts.as_slice() {
                [old, new, ..] => (Some((*old).to_owned()), Some((*new).to_owned())),
                [only] => (Some((*only).to_owned()), Some((*only).to_owned())),
                [] => (None, None),
            },
        };

        out.push(PackageDelta {
            name,
            arch,
            old_version,
            new_version,
            kind,
        });
    }
    out
}

fn parse_apt_history_stanza(stanza: &str, seen_ids: &mut std::collections::BTreeMap<String, usize>) -> Option<TransactionRecord> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in stanza.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(last) = fields.last_mut()
        {
            if !last.1.is_empty() {
                last.1.push(' ');
            }
            last.1.push_str(line.trim());
            continue;
        }
        if let Some((key, val)) = line.split_once(':') {
            fields.push((key.trim().to_owned(), val.trim().to_owned()));
        }
    }

    let mut start_raw: Option<String> = None;
    let mut end_raw: Option<String> = None;
    let mut commandline: Option<String> = None;
    let mut requested_by: Option<String> = None;
    let mut error_line: Option<String> = None;
    let mut deltas: Vec<PackageDelta> = Vec::new();

    for (key, val) in fields {
        match key.as_str() {
            "Start-Date" => start_raw = Some(val),
            "End-Date" => end_raw = Some(val),
            "Commandline" => commandline = Some(val),
            "Requested-By" => requested_by = Some(val),
            "Error" => {
                if !val.is_empty() {
                    error_line = Some(val);
                }
            }
            "Install" => deltas.extend(parse_apt_package_list(&val, DeltaKind::Install)),
            "Upgrade" => deltas.extend(parse_apt_package_list(&val, DeltaKind::Upgrade)),
            "Remove" => deltas.extend(parse_apt_package_list(&val, DeltaKind::Remove)),
            "Purge" => deltas.extend(parse_apt_package_list(&val, DeltaKind::Purge)),
            "Downgrade" => deltas.extend(parse_apt_package_list(&val, DeltaKind::Downgrade)),
            "Reinstall" => deltas.extend(parse_apt_package_list(&val, DeltaKind::Reinstall)),
            _ => {}
        }
    }

    let start_str = start_raw?;
    let started_utc = normalize_apt_timestamp(&start_str).unwrap_or(start_str);
    let finished_utc = end_raw
        .as_deref()
        .map(|s| normalize_apt_timestamp(s).unwrap_or_else(|| s.to_owned()));

    let status = if error_line.is_some() {
        TxStatus::Failed
    } else if finished_utc.is_some() {
        TxStatus::Succeeded
    } else {
        TxStatus::Interrupted
    };

    let compact_ts: String = started_utc
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let base_id = format!("apt-history-{compact_ts}");
    let count = seen_ids.entry(base_id.clone()).or_insert(0);
    *count += 1;
    let id = if *count == 1 {
        base_id
    } else {
        format!("{base_id}-{count}")
    };

    let mut note_parts = Vec::new();
    if let Some(cmd) = commandline
        && !cmd.is_empty()
    {
        note_parts.push(cmd);
    }
    if let Some(req_by) = requested_by
        && !req_by.is_empty()
    {
        note_parts.push(format!("by {req_by}"));
    }
    if let Some(err) = error_line {
        note_parts.push(format!("error: {err}"));
    }
    let snapshot_note = if note_parts.is_empty() {
        "APT history log".to_owned()
    } else {
        note_parts.join(" · ")
    };

    Some(TransactionRecord {
        id,
        started_utc,
        finished_utc,
        status,
        snapshot_note,
        deltas,
    })
}

/// Reads and parses `/var/log/apt/history.log` under `root`, returning up to `limit`
/// [`TransactionRecord`] entries newest first.
///
/// Refuses symlinks and bounds the read to [`MAX_LOG_READ`]. Returns an empty list if the file is
/// absent, unreadable, a symlink, or exceeds [`MAX_LOG_READ`].
pub fn load_apt_history_log(root: &SysRoot, limit: usize) -> Vec<TransactionRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let path = root.path(APT_HISTORY_LOG);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => {}
        _ => return Vec::new(),
    }

    let Ok(file) = File::open(&path) else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_LOG_READ + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Vec::new();
    }
    if buf.len() as u64 > MAX_LOG_READ {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);

    let mut seen_ids = std::collections::BTreeMap::new();
    let mut records = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            if !current.trim().is_empty()
                && let Some(rec) = parse_apt_history_stanza(&current, &mut seen_ids)
            {
                records.push(rec);
            }
            current.clear();
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    if !current.trim().is_empty()
        && let Some(rec) = parse_apt_history_stanza(&current, &mut seen_ids)
    {
        records.push(rec);
    }

    records.reverse();
    records.truncate(limit);
    records
}

fn records_overlap_within_window(a: &TransactionRecord, b: &TransactionRecord) -> bool {
    let (Some(ta), Some(tb)) = (
        parse_timestamp_secs(&a.started_utc),
        parse_timestamp_secs(&b.started_utc),
    ) else {
        return false;
    };
    if (ta - tb).abs() > DEDUP_WINDOW_SECS {
        return false;
    }
    if a.deltas.is_empty() || b.deltas.is_empty() {
        return false;
    }
    a.deltas
        .iter()
        .any(|da| b.deltas.iter().any(|db| da.name == db.name))
}

/// Loads and merges transaction history from both `<txlog_dir>/transactions.jsonl` and
/// `/var/log/apt/history.log` under `root`, newest first.
///
/// Deduplicates entries whose timestamps are within ±15 seconds and share at least one package,
/// preferring the richer `txlog` record over the APT log entry.
pub fn load_combined_history(
    root: &SysRoot,
    txlog_dir: &Path,
    limit: usize,
) -> Vec<TransactionRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let tx_records = load_history(txlog_dir, limit).unwrap_or_default();
    let apt_records = load_apt_history_log(root, limit);

    let mut combined: Vec<(TransactionRecord, bool)> = tx_records
        .iter()
        .cloned()
        .map(|r| (r, true))
        .collect();

    for apt_rec in apt_records {
        let duplicated = tx_records
            .iter()
            .any(|tx_rec| records_overlap_within_window(tx_rec, &apt_rec));
        if !duplicated {
            combined.push((apt_rec, false));
        }
    }

    combined.sort_by(|(a, a_is_tx), (b, b_is_tx)| {
        let ta = parse_timestamp_secs(&a.started_utc);
        let tb = parse_timestamp_secs(&b.started_utc);
        tb.cmp(&ta)
            .then_with(|| b.started_utc.cmp(&a.started_utc))
            .then_with(|| b_is_tx.cmp(a_is_tx))
    });

    combined.into_iter().take(limit).map(|(r, _)| r).collect()
}

/// Loads up to `limit` transaction records from `<state_dir>/transactions.jsonl`, newest first.
///
/// Refuses symlinks, bounds the read to [`MAX_LOG_READ`], and skips corrupt/truncated lines so a
/// single interrupted write does not hide earlier history.
pub fn load_history(state_dir: &Path, limit: usize) -> Result<Vec<TransactionRecord>, String> {
    match std::fs::symlink_metadata(state_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "refusing to read symlinked directory: {}",
                state_dir.display()
            ));
        }
        Ok(m) if !m.is_dir() => {
            return Err(format!("path is not a directory: {}", state_dir.display()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("failed to inspect {}: {e}", state_dir.display())),
    }

    let path = state_dir.join(TXLOG_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "refusing to read symlinked file: {}",
                path.display()
            ));
        }
        Ok(m) if !m.is_file() => {
            return Err(format!("path is not a regular file: {}", path.display()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("failed to inspect {}: {e}", path.display())),
    }

    let mut text = String::new();
    File::open(&path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?
        .take(MAX_LOG_READ + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_LOG_READ {
        return Err(format!(
            "transaction log exceeds maximum size ({MAX_LOG_READ} bytes)"
        ));
    }

    let mut records: Vec<TransactionRecord> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter_map(|l| TransactionRecord::from_json_line(l).ok())
        .collect();
    records.reverse();
    records.truncate(limit);
    Ok(records)
}

// ---------------------------------------------------------------------------
// Single-package downgrade planner (pure data/planning, never runs apt)
// ---------------------------------------------------------------------------

/// A previewed single-package downgrade derived from a recorded transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DowngradePlan {
    pub package: String,
    pub from_version: String,
    pub to_version: String,
    pub command_preview: Vec<String>,
}

/// Validates `pkg` and plans a single-package downgrade back to its pre-upgrade version from `rec`.
///
/// Pure planning only: never invokes apt or modifies the system.
pub fn plan_single_downgrade(rec: &TransactionRecord, pkg: &str) -> Result<DowngradePlan, String> {
    let valid_pkg = apt::PackageName::new(pkg)
        .ok_or_else(|| format!("invalid Debian package name: {pkg:?}"))?;

    let delta = rec
        .deltas
        .iter()
        .find(|d| d.name == valid_pkg.as_str())
        .ok_or_else(|| {
            format!(
                "package {} was not part of transaction {}",
                valid_pkg.as_str(),
                rec.id
            )
        })?;

    if delta.kind != DeltaKind::Upgrade {
        return Err(format!(
            "package {} was not upgraded in transaction {} (delta kind: {})",
            valid_pkg.as_str(),
            rec.id,
            delta.kind.as_str()
        ));
    }

    let old_ver = delta
        .old_version
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("missing previous version for {}", valid_pkg.as_str()))?;
    let new_ver = delta
        .new_version
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("missing upgraded version for {}", valid_pkg.as_str()))?;

    if !is_safe_deb_version(old_ver) {
        return Err(format!("unsafe or invalid previous version: {old_ver:?}"));
    }
    if !is_safe_deb_version(new_ver) {
        return Err(format!("unsafe or invalid upgraded version: {new_ver:?}"));
    }

    Ok(DowngradePlan {
        package: valid_pkg.as_str().to_owned(),
        from_version: new_ver.to_owned(),
        to_version: old_ver.to_owned(),
        command_preview: vec![
            "apt-get".to_owned(),
            "install".to_owned(),
            format!("{}={old_ver}", valid_pkg.as_str()),
        ],
    })
}

fn is_safe_deb_version(v: &str) -> bool {
    !v.is_empty()
        && !v.starts_with('-')
        && debver::DebVersion::parse(v).is_some()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'~' | b':'))
}

// ---------------------------------------------------------------------------
// Safe repair assessment (strictly read-only)
// ---------------------------------------------------------------------------

/// Risk classification of repairing dpkg/apt state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepairRisk {
    /// Package database is clean; no repair needed.
    NotNeeded,
    /// Interrupted or half-configured state can be repaired without removing any package.
    SafeAutoRepair,
    /// Repairing with `--fix-broken` would remove packages; requires explicit user consent.
    NeedsConsentRemoval { removals: Vec<String> },
    /// Another process holds an apt/dpkg lock.
    BlockedLocked { holders: Vec<String> },
    /// Could not safely determine repair risk.
    Unknown(String),
}

/// Strictly read-only assessment of whether dpkg/apt repair is needed and safe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairPlan {
    pub risk: RepairRisk,
    pub interrupted_journal: bool,
    pub audit_problems: Option<String>,
    pub steps: Vec<String>,
    pub summary: String,
}

/// Read-only repair assessment: checks locks, dpkg journal, `dpkg --audit`, and (when needed)
/// simulates `apt-get -s -o Debug::NoLocking=1 --fix-broken install`.
///
/// Never runs mutating commands and never emits `--force-*` flags.
pub fn assess_repair(root: &SysRoot, runner: &dyn CommandRunner) -> RepairPlan {
    match dpkg::lock_holders(root) {
        Ok(holders) if !holders.is_empty() => {
            let formatted: Vec<String> = holders.into_iter().map(format_lock_holder).collect();
            return RepairPlan {
                risk: RepairRisk::BlockedLocked { holders: formatted },
                interrupted_journal: false,
                audit_problems: None,
                steps: Vec::new(),
                summary:
                    "Package database is locked by another process; wait before attempting repair."
                        .to_owned(),
            };
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return RepairPlan {
                risk: RepairRisk::Unknown(format!("could not inspect dpkg locks: {e}")),
                interrupted_journal: false,
                audit_problems: None,
                steps: Vec::new(),
                summary: "Could not inspect package database locks to assess repair safety."
                    .to_owned(),
            };
        }
    }

    let interrupted_journal = match dpkg::interrupted(root) {
        Ok(v) => v,
        Err(e) => {
            return RepairPlan {
                risk: RepairRisk::Unknown(format!("could not inspect dpkg journal: {e}")),
                interrupted_journal: false,
                audit_problems: None,
                steps: Vec::new(),
                summary: "Could not inspect the dpkg updates journal to assess repair safety."
                    .to_owned(),
            };
        }
    };

    let audit_problems = match dpkg::audit(runner) {
        dpkg::Audit::Clean => None,
        dpkg::Audit::Problems(text) => Some(text),
        dpkg::Audit::Failed(msg) => {
            return RepairPlan {
                risk: RepairRisk::Unknown(msg),
                interrupted_journal,
                audit_problems: None,
                steps: Vec::new(),
                summary: "Could not run dpkg audit to assess package database health.".to_owned(),
            };
        }
    };

    if !interrupted_journal && audit_problems.is_none() {
        return RepairPlan {
            risk: RepairRisk::NotNeeded,
            interrupted_journal: false,
            audit_problems: None,
            steps: Vec::new(),
            summary: "Package database is clean and no repair is needed.".to_owned(),
        };
    }

    let fix_cmd = Cmd::parsed(apt::APT_GET)
        .args(["-s", "-o", "Debug::NoLocking=1", "--fix-broken", "install"])
        .timeout(apt::SIM_TIMEOUT);

    let sim = match runner.run(&fix_cmd) {
        Ok(out) => match apt::interpret(&out) {
            apt::AptCheck::Ok(s) => s,
            apt::AptCheck::Failed(reason) | apt::AptCheck::Unknown(reason) => {
                return RepairPlan {
                    risk: RepairRisk::Unknown(reason),
                    interrupted_journal,
                    audit_problems,
                    steps: Vec::new(),
                    summary: "Could not simulate fix-broken install to verify repair safety."
                        .to_owned(),
                };
            }
        },
        Err(e) => {
            return RepairPlan {
                risk: RepairRisk::Unknown(format!("apt-get could not run: {e}")),
                interrupted_journal,
                audit_problems,
                steps: Vec::new(),
                summary: "Could not run apt-get simulation to verify repair safety.".to_owned(),
            };
        }
    };

    if !sim.removals.is_empty() {
        let removals: Vec<String> = sim.removals.into_iter().map(|r| r.name).collect();
        return RepairPlan {
            risk: RepairRisk::NeedsConsentRemoval { removals },
            interrupted_journal,
            audit_problems,
            steps: Vec::new(),
            summary: "Repair simulation would remove packages and requires explicit user consent."
                .to_owned(),
        };
    }

    let mut steps = Vec::new();
    if interrupted_journal || audit_problems.is_some() {
        steps.push("dpkg --configure -a".to_owned());
    }
    steps.push("apt-get --fix-broken install".to_owned());

    RepairPlan {
        risk: RepairRisk::SafeAutoRepair,
        interrupted_journal,
        audit_problems,
        steps,
        summary: "Interrupted package state can be safely repaired without removing any packages."
            .to_owned(),
    }
}

fn format_lock_holder(h: dpkg::LockHolder) -> String {
    match (h.command, h.pid) {
        (Some(cmd), Some(pid)) => format!("{cmd} (pid {pid}) on {}", h.path.display()),
        (None, Some(pid)) => format!("pid {pid} on {}", h.path.display()),
        (Some(cmd), None) => format!("{cmd} on {}", h.path.display()),
        (None, None) => h.path.display().to_string(),
    }
}

// ---------------------------------------------------------------------------
// D63: Read-only package list backup
// ---------------------------------------------------------------------------

/// Snapshot of manually installed apt packages, held apt packages, and system Flatpak apps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageListBackup {
    pub captured_utc: String,
    pub manual_apt: Vec<String>,
    pub held_apt: Vec<String>,
    pub flatpak_system: Vec<String>,
}

/// Captures the current package lists using read-only commands.
///
/// Queries `apt-mark showmanual`, `apt-mark showhold`, and best-effort
/// `flatpak list --system --app --columns=application` (cleanly tolerating missing `flatpak`).
pub fn capture_package_list(
    runner: &dyn CommandRunner,
    captured_utc: &str,
) -> Result<PackageListBackup, String> {
    let manual_cmd = Cmd::parsed(apt::APT_MARK)
        .arg("showmanual")
        .timeout(apt::SIM_TIMEOUT);
    let manual_out = runner
        .run(&manual_cmd)
        .map_err(|e| format!("apt-mark could not run: {e}"))?;
    if manual_out.timed_out || !manual_out.success() {
        return Err(format!(
            "apt-mark showmanual failed: {}",
            manual_out.stderr_text().trim()
        ));
    }
    let manual_apt = sorted_unique_lines(&manual_out.stdout_text());

    let held_apt = apt::held(runner)?;

    let flatpak_cmd = Cmd::parsed(flatpak::FLATPAK)
        .args(["list", "--system", "--app", "--columns=application"])
        .timeout(flatpak::UPDATES_TIMEOUT);
    let flatpak_system = match runner.run(&flatpak_cmd) {
        Ok(out) if !out.timed_out && out.success() => sorted_unique_lines(&out.stdout_text()),
        Ok(_) => Vec::new(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(_) => Vec::new(),
    };

    Ok(PackageListBackup {
        captured_utc: captured_utc.to_owned(),
        manual_apt,
        held_apt,
        flatpak_system,
    })
}

fn sorted_unique_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines.dedup();
    lines
}

/// Saves `backup` atomically as `<backup_dir>/packages-<captured_utc>.json` with mode `0600`.
///
/// Refuses symlinks on `backup_dir` and the target file, validates `captured_utc` for filename
/// safety, writes to an exclusive temporary file in `backup_dir`, fsyncs, and renames into place.
pub fn save_package_list(backup_dir: &Path, backup: &PackageListBackup) -> Result<PathBuf, String> {
    if !is_safe_timestamp_token(&backup.captured_utc) {
        return Err(format!(
            "unsafe captured_utc for backup filename: {:?}",
            backup.captured_utc
        ));
    }

    ensure_secure_dir(backup_dir)?;
    let filename = format!("packages-{}.json", backup.captured_utc);
    let dest = backup_dir.join(&filename);
    refuse_symlink_file(&dest)?;

    let body = serde_json::to_string_pretty(&json!({
        "captured_utc": backup.captured_utc,
        "manual_apt": backup.manual_apt,
        "held_apt": backup.held_apt,
        "flatpak_system": backup.flatpak_system,
    }))
    .map_err(|e| format!("failed to serialise package list backup: {e}"))?;
    let mut bytes = body.into_bytes();
    bytes.push(b'\n');

    let (tmp_path, mut file) = create_temp_file(backup_dir, &filename)?;
    let result = (|| -> Result<(), String> {
        file.set_permissions(Permissions::from_mode(FILE_MODE))
            .map_err(|e| format!("failed to set backup file permissions: {e}"))?;
        file.write_all(&bytes)
            .map_err(|e| format!("failed to write package list backup: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync package list backup: {e}"))?;
        drop(file);
        std::fs::rename(&tmp_path, &dest)
            .map_err(|e| format!("failed to rename package list backup into place: {e}"))?;
        File::open(backup_dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("failed to sync backup directory: {e}"))?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result?;
    Ok(dest)
}

fn is_safe_timestamp_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
}

fn create_temp_file(dir: &Path, base: &str) -> Result<(PathBuf, File), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for _ in 0..100 {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = dir.join(format!(".{base}.{}.{nanos:x}.{n}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&p)
        {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("failed to create temporary file: {e}")),
        }
    }
    Err("could not allocate temporary file name".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixtures::Fixture;
    use crate::testkit::{FakeRunner, TempDir};
    use std::os::unix::fs::MetadataExt;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).expect("meta").permissions().mode() & 0o7777
    }

    fn fixture(stdout: &str, code: i32) -> Fixture {
        Fixture {
            id: "txlog-test".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            code,
        }
    }

    // ---- D21: snapshot detection ----

    #[test]
    fn detect_snapshots_finds_80snapper_and_skips_our_snapshot() {
        let tmp = TempDir::new("snap-hook").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let hook = root.path("/etc/apt/apt.conf.d/80snapper");
        std::fs::create_dir_all(hook.parent().expect("parent")).expect("mkdir");
        std::fs::write(&hook, "DPkg::Pre-Invoke { \"snapper\"; };\n").expect("write");
        // Even if snapper config also exists, external apt hook wins so we never double-snapshot.
        let cfg = root.path("/etc/snapper/configs/root");
        std::fs::create_dir_all(cfg.parent().expect("parent")).expect("mkdir");
        std::fs::write(&cfg, "SUBVOLUME=\"/\"\n").expect("write");

        let presence = detect_snapshots(&root);
        assert_eq!(
            presence,
            SnapshotPresence::ExternalAptHook {
                hook_path: PathBuf::from("/etc/apt/apt.conf.d/80snapper"),
            }
        );
        assert!(should_skip_our_snapshot(&presence));
    }

    #[test]
    fn detect_snapshots_finds_snapper_config_without_hook() {
        let tmp = TempDir::new("snap-cfg").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let cfg = root.path("/etc/snapper/configs/root");
        std::fs::create_dir_all(cfg.parent().expect("parent")).expect("mkdir");
        std::fs::write(&cfg, "SUBVOLUME=\"/\"\n").expect("write");
        // Disabled/backup hook files must be ignored.
        let ignored = root.path("/etc/apt/apt.conf.d/80snapper.dpkg-old");
        std::fs::create_dir_all(ignored.parent().expect("parent")).expect("mkdir");
        std::fs::write(&ignored, "").expect("write");

        let presence = detect_snapshots(&root);
        assert_eq!(
            presence,
            SnapshotPresence::SnapperConfigured {
                config_path: PathBuf::from("/etc/snapper/configs/root"),
            }
        );
        assert!(!should_skip_our_snapshot(&presence));
    }

    #[test]
    fn detect_snapshots_reports_ext4_from_proc_mounts() {
        let tmp = TempDir::new("snap-ext4").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let mounts = root.path("/proc/mounts");
        std::fs::create_dir_all(mounts.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &mounts,
            "rootfs / rootfs rw 0 0\n\
             /dev/nvme0n1p2 / ext4 rw,relatime,errors=remount-ro 0 0\n\
             /dev/nvme0n1p1 /boot/efi vfat rw 0 0\n",
        )
        .expect("write");

        let presence = detect_snapshots(&root);
        assert_eq!(
            presence,
            SnapshotPresence::None {
                root_fs: Some("ext4".to_owned()),
            }
        );
        assert!(should_skip_our_snapshot(&presence));
    }

    // ---- D21a: transaction log ----

    #[test]
    fn transaction_record_from_simulation_and_jsonl_round_trip() {
        let sim_text = "\
Inst bash [5.3-4] (5.3-5 Debian:unstable [amd64])
Inst less (710+really668-1 Debian:unstable [amd64])
Remv obsolete-pkg [1.0-1]
Purg old-conf [0.9-1]
1 upgraded, 1 newly installed, 2 to remove and 0 not upgraded.
";
        let sim = apt::parse_simulation(sim_text).expect("sim");
        let mut rec = TransactionRecord::from_simulation(
            "tx-20261122-001",
            "2026-11-22T12:00:00Z",
            "none (ext4)",
            &sim,
        );
        assert_eq!(rec.status, TxStatus::Planned);
        assert_eq!(rec.deltas.len(), 4);
        assert_eq!(rec.deltas[0].kind, DeltaKind::Upgrade);
        assert_eq!(rec.deltas[1].kind, DeltaKind::Install);
        assert_eq!(rec.deltas[2].kind, DeltaKind::Remove);
        assert_eq!(rec.deltas[3].kind, DeltaKind::Purge);

        rec.status = TxStatus::Succeeded;
        rec.finished_utc = Some("2026-11-22T12:01:30Z".to_owned());

        let line = rec.to_json_line();
        assert!(!line.contains('\n'));
        let decoded = TransactionRecord::from_json_line(&line).expect("decode");
        assert_eq!(decoded, rec);
    }

    #[test]
    fn append_and_load_history_newest_first_skips_corrupt_and_refuses_symlinks() {
        let tmp = TempDir::new("txlog").expect("tmp");
        let state_dir = tmp.path().join("state");

        let mk = |id: &str| TransactionRecord {
            id: id.to_owned(),
            started_utc: "2026-11-22T12:00:00Z".to_owned(),
            finished_utc: Some("2026-11-22T12:00:10Z".to_owned()),
            status: TxStatus::Succeeded,
            snapshot_note: "none (ext4)".to_owned(),
            deltas: vec![PackageDelta {
                name: "bash".to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: Some("5.3-4".to_owned()),
                new_version: Some("5.3-5".to_owned()),
                kind: DeltaKind::Upgrade,
            }],
        };

        let log_path = append_record(&state_dir, &mk("tx-1")).expect("append 1");
        assert_eq!(mode(&state_dir), STATE_DIR_MODE);
        assert_eq!(mode(&log_path), FILE_MODE);

        // Inject a corrupt/truncated line between valid records.
        let mut f = OpenOptions::new()
            .append(true)
            .open(&log_path)
            .expect("open");
        writeln!(f, "{{truncated-json").expect("write corrupt");

        append_record(&state_dir, &mk("tx-2")).expect("append 2");
        append_record(&state_dir, &mk("tx-3")).expect("append 3");

        let history = load_history(&state_dir, 2).expect("load");
        let ids: Vec<&str> = history.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["tx-3", "tx-2"]);

        // Symlinked directory is refused.
        let link_dir = tmp.path().join("state-link");
        std::os::unix::fs::symlink(&state_dir, &link_dir).expect("symlink dir");
        assert!(append_record(&link_dir, &mk("tx-4")).is_err());
        assert!(load_history(&link_dir, 10).is_err());

        // Symlinked transactions.jsonl is refused.
        let bad_dir = tmp.path().join("bad-state");
        std::fs::create_dir(&bad_dir).expect("mkdir");
        let victim = tmp.path().join("victim.txt");
        std::fs::write(&victim, "keep").expect("write");
        std::os::unix::fs::symlink(&victim, bad_dir.join(TXLOG_FILE)).expect("symlink file");
        assert!(append_record(&bad_dir, &mk("tx-5")).is_err());
        assert!(load_history(&bad_dir, 10).is_err());
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "keep");
    }

    // ---- D21a: single-package downgrade planner ----

    #[test]
    fn plan_single_downgrade_validates_and_builds_preview() {
        let rec = TransactionRecord {
            id: "tx-1".to_owned(),
            started_utc: "2026-11-22T12:00:00Z".to_owned(),
            finished_utc: None,
            status: TxStatus::Succeeded,
            snapshot_note: "none".to_owned(),
            deltas: vec![
                PackageDelta {
                    name: "bash".to_owned(),
                    arch: Some("amd64".to_owned()),
                    old_version: Some("5.3-4".to_owned()),
                    new_version: Some("5.3-5".to_owned()),
                    kind: DeltaKind::Upgrade,
                },
                PackageDelta {
                    name: "less".to_owned(),
                    arch: Some("amd64".to_owned()),
                    old_version: None,
                    new_version: Some("710-1".to_owned()),
                    kind: DeltaKind::Install,
                },
                PackageDelta {
                    name: "evilpkg".to_owned(),
                    arch: Some("amd64".to_owned()),
                    old_version: Some("1.0;rm -rf /".to_owned()),
                    new_version: Some("1.1".to_owned()),
                    kind: DeltaKind::Upgrade,
                },
            ],
        };

        let plan = plan_single_downgrade(&rec, "bash").expect("downgrade bash");
        assert_eq!(
            plan,
            DowngradePlan {
                package: "bash".to_owned(),
                from_version: "5.3-5".to_owned(),
                to_version: "5.3-4".to_owned(),
                command_preview: vec![
                    "apt-get".to_owned(),
                    "install".to_owned(),
                    "bash=5.3-4".to_owned(),
                ],
            }
        );

        // Rejects invalid package names, newly installed packages, missing packages, unsafe versions.
        assert!(plan_single_downgrade(&rec, "--force-all").is_err());
        assert!(plan_single_downgrade(&rec, "Bash").is_err());
        assert!(plan_single_downgrade(&rec, "less").is_err());
        assert!(plan_single_downgrade(&rec, "nonexistent").is_err());
        assert!(plan_single_downgrade(&rec, "evilpkg").is_err());
    }

    // ---- D21a: safe repair assessment ----

    #[test]
    fn assess_repair_clean_system_is_not_needed() {
        let tmp = TempDir::new("repair-clean").expect("tmp");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/proc")).expect("mkdir");
        std::fs::write(root.path("/proc/locks"), "").expect("write");

        let fake = FakeRunner::new().on(&["dpkg", "--audit"], fixture("", 0));
        let plan = assess_repair(&root, &fake);
        assert_eq!(plan.risk, RepairRisk::NotNeeded);
        assert!(!plan.interrupted_journal);
        assert!(plan.audit_problems.is_none());
        assert!(plan.steps.is_empty());
        assert_eq!(fake.calls_to("apt-get").len(), 0);
    }

    #[test]
    fn assess_repair_blocks_when_dpkg_lock_is_held() {
        let tmp = TempDir::new("repair-locked").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let lock = root.path("/var/lib/dpkg/lock-frontend");
        std::fs::create_dir_all(lock.parent().expect("parent")).expect("mkdir");
        std::fs::write(&lock, "").expect("write");
        let ino = std::fs::metadata(&lock).expect("meta").ino();
        std::fs::create_dir_all(root.path("/proc/999")).expect("mkdir");
        std::fs::write(root.path("/proc/999/comm"), "apt-get\n").expect("write");
        std::fs::write(
            root.path("/proc/locks"),
            format!("1: POSIX  ADVISORY  WRITE 999 00:2a:{ino} 0 EOF\n"),
        )
        .expect("write");

        let fake = FakeRunner::new();
        let plan = assess_repair(&root, &fake);
        assert!(matches!(
            plan.risk,
            RepairRisk::BlockedLocked { ref holders }
                if holders.len() == 1 && holders[0].contains("apt-get (pid 999)")
        ));
        assert!(plan.steps.is_empty());
        assert_eq!(fake.calls().len(), 0);
    }

    #[test]
    fn assess_repair_interrupted_with_zero_removals_is_safe_auto_repair() {
        let tmp = TempDir::new("repair-safe").expect("tmp");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/proc")).expect("mkdir");
        std::fs::write(root.path("/proc/locks"), "").expect("write");
        let updates = root.path(dpkg::UPDATES_DIR);
        std::fs::create_dir_all(&updates).expect("mkdir");
        std::fs::write(updates.join("0001"), "").expect("write");

        let fake = FakeRunner::new()
            .on(&["dpkg", "--audit"], fixture("", 0))
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "--fix-broken",
                    "install",
                ],
                fixture(
                    "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
                    0,
                ),
            );

        let plan = assess_repair(&root, &fake);
        assert_eq!(plan.risk, RepairRisk::SafeAutoRepair);
        assert!(plan.interrupted_journal);
        assert_eq!(
            plan.steps,
            ["dpkg --configure -a", "apt-get --fix-broken install"]
        );
        assert!(plan.steps.iter().all(|s| !s.contains("--force")));
    }

    #[test]
    fn assess_repair_refuses_auto_repair_when_fix_broken_would_remove_packages() {
        let tmp = TempDir::new("repair-remv").expect("tmp");
        let root = SysRoot::at(tmp.path());
        std::fs::create_dir_all(root.path("/proc")).expect("mkdir");
        std::fs::write(root.path("/proc/locks"), "").expect("write");

        let sim_remv = "\
The following packages will be REMOVED:
  gnome-shell
0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.
Remv gnome-shell [48.0-1]
";
        let fake = FakeRunner::new()
            .on(
                &["dpkg", "--audit"],
                fixture(
                    "The following packages have been unpacked but not yet configured:\n foo\n",
                    1,
                ),
            )
            .on(
                &[
                    "apt-get",
                    "-s",
                    "-o",
                    "Debug::NoLocking=1",
                    "--fix-broken",
                    "install",
                ],
                fixture(sim_remv, 0),
            );

        let plan = assess_repair(&root, &fake);
        assert_eq!(
            plan.risk,
            RepairRisk::NeedsConsentRemoval {
                removals: vec!["gnome-shell".to_owned()],
            }
        );
        assert!(plan.audit_problems.is_some());
        assert!(plan.steps.is_empty());
    }

    // ---- D63: package list backup ----

    #[test]
    fn capture_and_save_package_list_tolerates_missing_flatpak_and_saves_atomically() {
        let fake = FakeRunner::new()
            .on(&["apt-mark", "showmanual"], fixture("vim\nbash\nbash\n", 0))
            .on(&["apt-mark", "showhold"], fixture("libsystemd0\n", 0))
            .not_installed("flatpak");

        let backup =
            capture_package_list(&fake, "2026-11-22T13:00:00Z").expect("capture without flatpak");
        assert_eq!(backup.manual_apt, ["bash", "vim"]);
        assert_eq!(backup.held_apt, ["libsystemd0"]);
        assert!(backup.flatpak_system.is_empty());

        let tmp = TempDir::new("pkg-backup").expect("tmp");
        let dir = tmp.path().join("backups");
        let saved = save_package_list(&dir, &backup).expect("save");
        assert_eq!(
            saved.file_name().and_then(|n| n.to_str()),
            Some("packages-2026-11-22T13:00:00Z.json")
        );
        assert_eq!(mode(&dir), STATE_DIR_MODE);
        assert_eq!(mode(&saved), FILE_MODE);

        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&saved).expect("read")).expect("json");
        assert_eq!(parsed["captured_utc"], "2026-11-22T13:00:00Z");
        assert_eq!(parsed["manual_apt"], json!(["bash", "vim"]));
        assert_eq!(parsed["held_apt"], json!(["libsystemd0"]));
        assert_eq!(parsed["flatpak_system"], json!([]));

        // Rejects unsafe timestamp tokens and symlink targets.
        let mut bad_ts = backup.clone();
        bad_ts.captured_utc = "../escape".to_owned();
        assert!(save_package_list(&dir, &bad_ts).is_err());

        let link_dir = tmp.path().join("link-backups");
        std::os::unix::fs::symlink(&dir, &link_dir).expect("symlink");
        assert!(save_package_list(&link_dir, &backup).is_err());
    }

    #[test]
    fn capture_package_list_includes_system_flatpaks_when_installed() {
        let fake = FakeRunner::new()
            .on(&["apt-mark", "showmanual"], fixture("bash\n", 0))
            .on(&["apt-mark", "showhold"], fixture("", 0))
            .on(
                &[
                    "flatpak",
                    "list",
                    "--system",
                    "--app",
                    "--columns=application",
                ],
                fixture("org.mozilla.firefox\nio.mpv.Mpv\n", 0),
            );

        let backup =
            capture_package_list(&fake, "2026-11-22T13:05:00Z").expect("capture with flatpak");
        assert_eq!(backup.flatpak_system, ["io.mpv.Mpv", "org.mozilla.firefox"]);
    }

    // ---- Shared txlog append, APT history parser, combined deduplication ----

    #[test]
    fn append_shared_record_sets_0755_0644_and_refuses_symlinks() {
        let tmp = TempDir::new("txlog-shared").expect("tmp");
        let state_dir = tmp.path().join("shared-state");

        let rec = TransactionRecord {
            id: "tx-shared-1".to_owned(),
            started_utc: "2026-12-06T10:00:00Z".to_owned(),
            finished_utc: Some("2026-12-06T10:00:12Z".to_owned()),
            status: TxStatus::Succeeded,
            snapshot_note: "apply-plan".to_owned(),
            deltas: vec![PackageDelta {
                name: "pipewire".to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: Some("1.4.1-1".to_owned()),
                new_version: Some("1.4.2-1".to_owned()),
                kind: DeltaKind::Upgrade,
            }],
        };

        let log_path = append_shared_record(&state_dir, &rec).expect("append shared");
        assert_eq!(mode(&state_dir), SHARED_DIR_MODE);
        assert_eq!(mode(&log_path), SHARED_FILE_MODE);

        let loaded = load_history(&state_dir, 10).expect("load shared");
        assert_eq!(loaded, vec![rec.clone()]);

        // Symlinked directory is refused.
        let link_dir = tmp.path().join("link-shared");
        std::os::unix::fs::symlink(&state_dir, &link_dir).expect("symlink dir");
        assert!(append_shared_record(&link_dir, &rec).is_err());

        // Symlinked transactions.jsonl is refused without touching target.
        let bad_dir = tmp.path().join("bad-shared");
        std::fs::create_dir(&bad_dir).expect("mkdir");
        let victim = tmp.path().join("victim.txt");
        std::fs::write(&victim, "untouched").expect("write");
        std::os::unix::fs::symlink(&victim, bad_dir.join(TXLOG_FILE)).expect("symlink file");
        assert!(append_shared_record(&bad_dir, &rec).is_err());
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "untouched");
    }

    #[test]
    fn load_apt_history_log_parses_real_stanzas_multiline_and_refuses_symlinks() {
        let tmp = TempDir::new("apt-history").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let log_path = root.path(APT_HISTORY_LOG);
        std::fs::create_dir_all(log_path.parent().expect("parent")).expect("mkdir");

        let sample = "\
Start-Date: 2026-12-04  09:15:00
Commandline: apt-get install -y pipewire
Requested-By: tux (1000)
Install: libspa-0.2-modules:amd64 (1.4.1-1, automatic), pipewire:amd64 (1.4.1-1)
End-Date: 2026-12-04  09:15:18

Start-Date: 2026-12-05  14:22:01
Commandline: /usr/bin/apt-get upgrade --with-new-pkgs -y
Requested-By: tux (1000)
Upgrade: pipewire:amd64 (1.4.1-1, 1.4.2-1),
 mesa-vulkan-drivers:amd64 (25.0.1-1, 25.0.2-1), mesa-vulkan-drivers:i386 (25.0.1-1, 25.0.2-1)
Remove: old-helper:amd64 (0.9-1, automatic)
Purge: legacy-conf:all (0.8-1)
End-Date: 2026-12-05  14:22:45

Start-Date: 2026-12-06  08:00:00
Commandline: apt-get install broken-pkg
Error: Sub-process /usr/bin/dpkg returned an error code (1)
End-Date: 2026-12-06  08:00:09
";
        std::fs::write(&log_path, sample).expect("write history.log");

        let records = load_apt_history_log(&root, 10);
        assert_eq!(records.len(), 3);

        // Newest first.
        assert_eq!(records[0].started_utc, "2026-12-06T08:00:00Z");
        assert_eq!(records[0].status, TxStatus::Failed);
        assert!(records[0].snapshot_note.contains("broken-pkg"));
        assert!(records[0].snapshot_note.contains("dpkg returned an error"));

        assert_eq!(records[1].started_utc, "2026-12-05T14:22:01Z");
        assert_eq!(records[1].finished_utc.as_deref(), Some("2026-12-05T14:22:45Z"));
        assert_eq!(records[1].status, TxStatus::Succeeded);
        assert!(records[1].snapshot_note.contains("apt-get upgrade"));
        assert_eq!(records[1].deltas.len(), 5);
        assert_eq!(
            records[1].deltas[0],
            PackageDelta {
                name: "pipewire".to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: Some("1.4.1-1".to_owned()),
                new_version: Some("1.4.2-1".to_owned()),
                kind: DeltaKind::Upgrade,
            }
        );
        assert_eq!(records[1].deltas[1].name, "mesa-vulkan-drivers");
        assert_eq!(records[1].deltas[1].arch.as_deref(), Some("amd64"));
        assert_eq!(records[1].deltas[2].name, "mesa-vulkan-drivers");
        assert_eq!(records[1].deltas[2].arch.as_deref(), Some("i386"));
        assert_eq!(
            records[1].deltas[3],
            PackageDelta {
                name: "old-helper".to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: Some("0.9-1".to_owned()),
                new_version: None,
                kind: DeltaKind::Remove,
            }
        );
        assert_eq!(
            records[1].deltas[4],
            PackageDelta {
                name: "legacy-conf".to_owned(),
                arch: Some("all".to_owned()),
                old_version: Some("0.8-1".to_owned()),
                new_version: None,
                kind: DeltaKind::Purge,
            }
        );

        // Oldest stanza: automatic flag stripped from Install version.
        assert_eq!(records[2].started_utc, "2026-12-04T09:15:00Z");
        assert_eq!(
            records[2].deltas[0],
            PackageDelta {
                name: "libspa-0.2-modules".to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: None,
                new_version: Some("1.4.1-1".to_owned()),
                kind: DeltaKind::Install,
            }
        );

        // Limit is respected.
        assert_eq!(load_apt_history_log(&root, 2).len(), 2);

        // Symlinked history.log is refused.
        let sym_tmp = TempDir::new("apt-history-sym").expect("tmp");
        let sym_root = SysRoot::at(sym_tmp.path());
        let sym_log = sym_root.path(APT_HISTORY_LOG);
        std::fs::create_dir_all(sym_log.parent().expect("parent")).expect("mkdir");
        std::os::unix::fs::symlink(&log_path, &sym_log).expect("symlink");
        assert!(load_apt_history_log(&sym_root, 10).is_empty());
    }

    #[test]
    fn load_combined_history_deduplicates_within_window_and_sorts_newest_first() {
        let tmp = TempDir::new("combined-history").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let tx_dir = root.path("/var/lib/debian-update");

        // Rich txlog record at 14:22:05Z (4 seconds after APT history log entry at 14:22:01).
        let tx_rec = TransactionRecord {
            id: "tx-helper-1".to_owned(),
            started_utc: "2026-12-05T14:22:05Z".to_owned(),
            finished_utc: Some("2026-12-05T14:22:46Z".to_owned()),
            status: TxStatus::Succeeded,
            snapshot_note: "apply-plan · snapshot none (ext4)".to_owned(),
            deltas: vec![PackageDelta {
                name: "pipewire".to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: Some("1.4.1-1".to_owned()),
                new_version: Some("1.4.2-1".to_owned()),
                kind: DeltaKind::Upgrade,
            }],
        };
        append_shared_record(&tx_dir, &tx_rec).expect("append tx");

        // APT history log has:
        // 1) An older distinct run (10:00:00) -> kept
        // 2) A duplicate of tx-helper-1 (14:22:01, within 15s, overlapping pipewire) -> deduplicated
        // 3) A newer distinct CLI run (16:30:00) -> kept and sorted first
        let apt_log = root.path(APT_HISTORY_LOG);
        std::fs::create_dir_all(apt_log.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &apt_log,
            "\
Start-Date: 2026-12-05  10:00:00
Commandline: apt-get install mesa-utils
Install: mesa-utils:amd64 (9.0.0-2)
End-Date: 2026-12-05  10:00:05

Start-Date: 2026-12-05  14:22:01
Commandline: /usr/bin/apt-get upgrade --with-new-pkgs -y
Upgrade: pipewire:amd64 (1.4.1-1, 1.4.2-1)
End-Date: 2026-12-05  14:22:45

Start-Date: 2026-12-05  16:30:00
Commandline: apt-get install nvidia-smi
Install: nvidia-smi:amd64 (570.124-1)
End-Date: 2026-12-05  16:30:10
",
        )
        .expect("write apt history");

        let combined = load_combined_history(&root, &tx_dir, 10);
        assert_eq!(combined.len(), 3);
        assert_eq!(combined[0].started_utc, "2026-12-05T16:30:00Z");
        assert_eq!(combined[0].deltas[0].name, "nvidia-smi");
        // Richer txlog record won over the duplicate apt-history stanza.
        assert_eq!(combined[1].id, "tx-helper-1");
        assert_eq!(combined[1].snapshot_note, "apply-plan · snapshot none (ext4)");
        assert_eq!(combined[2].started_utc, "2026-12-05T10:00:00Z");
        assert_eq!(combined[2].deltas[0].name, "mesa-utils");
    }

    #[test]
    fn diff_installed_packages_detects_install_upgrade_downgrade_and_remove() {
        let mk = |name: &str, ver: &str, arch: &str| dpkg::Package {
            name: name.to_owned(),
            version: ver.to_owned(),
            arch: arch.to_owned(),
            status: "ii ".to_owned(),
            source: name.to_owned(),
        };
        let before = vec![
            mk("pipewire", "1.4.1-1", "amd64"),
            mk("mesa", "25.0.2-1", "amd64"),
            mk("old-tool", "0.5-1", "amd64"),
            mk("unchanged", "1.0-1", "amd64"),
        ];
        let after = vec![
            mk("pipewire", "1.4.2-1", "amd64"),
            mk("mesa", "25.0.1-1", "amd64"),
            mk("new-tool", "2.0-1", "amd64"),
            mk("unchanged", "1.0-1", "amd64"),
        ];

        let deltas = diff_installed_packages(&before, &after);
        assert_eq!(deltas.len(), 4);
        assert_eq!(deltas[0].name, "mesa");
        assert_eq!(deltas[0].kind, DeltaKind::Downgrade);
        assert_eq!(deltas[1].name, "new-tool");
        assert_eq!(deltas[1].kind, DeltaKind::Install);
        assert_eq!(deltas[2].name, "old-tool");
        assert_eq!(deltas[2].kind, DeltaKind::Remove);
        assert_eq!(deltas[3].name, "pipewire");
        assert_eq!(deltas[3].kind, DeltaKind::Upgrade);
    }
}
