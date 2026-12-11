//! Read-only Snapper/Btrfs snapshots and transaction history integrator.
//!
//! Probes Snapper availability (`/usr/bin/snapper`) and lists snapshots via [`CommandRunner`],
//! detects whether Debian's `/etc/apt/apt.conf.d/80snapper` APT hook and a Btrfs `/` root
//! filesystem (`/proc/self/mountinfo`) are present via [`SysRoot`], and combines the snapshot
//! overview with [`txlog::TransactionRecord`] entries into a single [`SnapshotsReport`].
//!
//! Strictly read-only: never creates, modifies, or deletes snapshots, configs, or logs.

use crate::runner::{Cmd, CommandRunner, Output};
use crate::sysroot::SysRoot;
use crate::txlog::{self, SnapshotPresence, TransactionRecord};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `snapper` binary on Debian.
pub const SNAPPER: &str = "/usr/bin/snapper";

/// Default Snapper configuration name for the root filesystem.
pub const DEFAULT_CONFIG: &str = "root";

/// Columns requested from `snapper list --columns`.
pub const SNAPPER_COLUMNS: &str = "number,type,pre-number,date,cleanup,description";

/// Debian's APT Snapper hook path.
pub const APT_80SNAPPER_HOOK: &str = "/etc/apt/apt.conf.d/80snapper";

/// Debian Snapper defaults file (`DISABLE_APT_SNAPSHOT`).
pub const SNAPPER_DEFAULTS_FILE: &str = "/etc/default/snapper";

/// Snapper's default root configuration path.
pub const SNAPPER_ROOT_CONFIG: &str = "/etc/snapper/configs/root";

/// Timeshift binary path (preinstalled OOTB on Linux Mint).
pub const TIMESHIFT_BIN: &str = "/usr/bin/timeshift";

/// Primary Timeshift JSON configuration path (`/etc/timeshift/timeshift.json`).
pub const TIMESHIFT_CONFIG: &str = "/etc/timeshift/timeshift.json";

/// Legacy Timeshift JSON configuration path (`/etc/timeshift.json`).
pub const TIMESHIFT_LEGACY_CONFIG: &str = "/etc/timeshift.json";

/// Maximum bytes read from `timeshift.json` (256 KiB).
const MAX_TIMESHIFT_CONFIG_BYTES: u64 = 256 * 1024;

/// Mountinfo path inspected for `/` filesystem and Btrfs subvolume detection.
pub const PROC_MOUNTINFO: &str = "/proc/self/mountinfo";

/// Default timeout for read-only `snapper list` queries.
pub const SNAPPER_TIMEOUT: Duration = Duration::from_secs(15);

/// Default maximum number of transaction records loaded when using [`inspect_with_state_dir`].
pub const DEFAULT_TXLOG_LIMIT: usize = 50;

/// Builds `snapper --no-dbus -c <config> list --columns number,type,pre-number,date,cleanup,description`.
pub fn snapper_list_cmd(config: &str) -> Cmd {
    Cmd::parsed(SNAPPER)
        .args([
            "--no-dbus",
            "-c",
            config,
            "list",
            "--columns",
            SNAPPER_COLUMNS,
        ])
        .timeout(SNAPPER_TIMEOUT)
}

/// Builds the fallback `snapper --no-dbus -c <config> list` command (standard columns).
pub fn snapper_list_plain_cmd(config: &str) -> Cmd {
    Cmd::parsed(SNAPPER)
        .args(["--no-dbus", "-c", config, "list"])
        .timeout(SNAPPER_TIMEOUT)
}

/// Availability and access state of the snapshot backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotBackend {
    /// Snapper is installed and returned snapshots for `config`.
    Snapper { config: String },
    /// Snapper is installed, but the current user lacks permission to list snapshots
    /// (for example, unprivileged user without read access to `/etc/snapper/configs/root` or
    /// `/.snapshots`).
    PermissionDenied { detail: String },
    /// Snapper is not installed, not configured for `root`, or failed for another reason.
    Unavailable { reason: String },
}

impl SnapshotBackend {
    /// Returns `true` when Snapper snapshots were successfully queried.
    pub fn is_available(&self) -> bool {
        matches!(self, SnapshotBackend::Snapper { .. })
    }

    /// Returns `true` when querying snapshots was denied due to insufficient permissions.
    pub fn is_permission_denied(&self) -> bool {
        matches!(self, SnapshotBackend::PermissionDenied { .. })
    }
}

/// Snapper snapshot type column (`single`, `pre`, `post`, or unknown).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotType {
    /// Standalone snapshot (`single`).
    Single,
    /// Pre-transaction snapshot (`pre`).
    Pre,
    /// Post-transaction snapshot paired with a `pre` snapshot (`post`).
    Post,
    /// Any other unrecognized type string reported by Snapper.
    Other(String),
}

impl SnapshotType {
    /// Lowercase display/wire string for this snapshot type (`"single"`, `"pre"`, `"post"`, or custom).
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            SnapshotType::Single => "single",
            SnapshotType::Pre => "pre",
            SnapshotType::Post => "post",
            SnapshotType::Other(other) => other.as_str(),
        }
    }

    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "single" => SnapshotType::Single,
            "pre" => SnapshotType::Pre,
            "post" => SnapshotType::Post,
            other => SnapshotType::Other(other.to_owned()),
        }
    }
}

/// One parsed row from `snapper list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotEntry {
    /// Snapshot number (`#`).
    pub number: u64,
    /// Snapshot type (`single`, `pre`, `post`).
    pub kind: SnapshotType,
    /// Associated `pre` snapshot number when `kind == SnapshotType::Post`.
    pub pre_number: Option<u64>,
    /// Timestamp string as printed by Snapper (`None` for snapshot `0` / empty date).
    pub date: Option<String>,
    /// Cleanup algorithm (`number`, `timeline`, `empty-pre-post`, etc.), if set.
    pub cleanup: Option<String>,
    /// Snapshot description (e.g. `current`, `apt`, `boot`).
    pub description: String,
}

/// Filesystem information for `/` parsed from `/proc/self/mountinfo` (with fallback to
/// `/proc/mounts`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootFsInfo {
    /// Filesystem type mounted at `/` (e.g. `btrfs`, `ext4`, `xfs`).
    pub fstype: Option<String>,
    /// `true` when `/` is mounted on `btrfs`.
    pub is_btrfs: bool,
    /// Btrfs subvolume path (e.g. `/@rootfs` or `/@`), when mounted on `btrfs`.
    pub subvolume: Option<String>,
}

/// Snapshot storage mode configured in `/etc/timeshift/timeshift.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeshiftMode {
    /// RSYNC-based snapshots (Linux Mint default on ext4).
    Rsync,
    /// Btrfs subvolume (`@` / `@home`) snapshots.
    Btrfs,
}

impl TimeshiftMode {
    /// Human-readable mode label (`"RSYNC"` or `"Btrfs"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rsync => "RSYNC",
            Self::Btrfs => "Btrfs",
        }
    }
}

/// Passive read-only Timeshift detection (Linux Mint OOTB snapshot tool).
///
/// Inspects `/usr/bin/timeshift` and `/etc/timeshift/timeshift.json` without executing
/// `timeshift --list` unprivileged (which requires root and fails with a permission error).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimeshiftStatus {
    /// `true` when `/usr/bin/timeshift` (or a Timeshift configuration file) exists under `SysRoot`.
    pub installed: bool,
    /// Logical path to the detected Timeshift config file, when present.
    pub config_path: Option<PathBuf>,
    /// `true` when Timeshift has completed first-run setup and has an active target/mode or schedule.
    pub configured: bool,
    /// Configured snapshot mode (`Rsync` or `Btrfs`), when `timeshift.json` parsed cleanly.
    pub mode: Option<TimeshiftMode>,
    /// Configured backup target UUID from `backup_device_uuid`, if non-empty.
    pub backup_device_uuid: Option<String>,
    /// Active schedule intervals (`monthly`, `weekly`, `daily`, `hourly`, `boot`).
    pub schedules: Vec<String>,
}

impl TimeshiftStatus {
    /// Returns `true` when Timeshift is configured and ready.
    #[must_use]
    pub const fn is_configured(&self) -> bool {
        self.configured
    }

    /// Returns a concise, calm summary of the Timeshift state, or `None` if Timeshift is absent.
    #[must_use]
    pub fn summary(&self) -> Option<String> {
        if !self.installed && !self.configured {
            return None;
        }
        if !self.configured {
            return Some("Timeshift is installed (initial setup pending).".to_owned());
        }
        let mode_label = self.mode.map_or("configured", TimeshiftMode::as_str);
        if self.schedules.is_empty() {
            Some(format!("Timeshift configured ({mode_label})."))
        } else {
            Some(format!(
                "Timeshift configured ({mode_label}; {}).",
                self.schedules.join(", ")
            ))
        }
    }
}

/// Combined read-only Snapper/Btrfs/Timeshift snapshot and transaction history report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotsReport {
    /// Status of the Snapper backend probe.
    pub backend: SnapshotBackend,
    /// Root filesystem (`/`) detection from `/proc/self/mountinfo`.
    pub root_fs: RootFsInfo,
    /// `true` if `/etc/apt/apt.conf.d/80snapper` exists as a regular file.
    pub apt_80snapper_hook: bool,
    /// Path of the detected APT snapper hook, if any (including `80snapper` or `*snapper*`).
    pub apt_hook_path: Option<PathBuf>,
    /// `true` if `/etc/snapper/configs/root` exists as a regular file.
    pub snapper_root_config_present: bool,
    /// D21 snapshot presence classification from [`txlog::detect_snapshots`].
    pub presence: SnapshotPresence,
    /// Parsed Snapper snapshots (empty when backend is unavailable or permission-denied).
    pub snapshots: Vec<SnapshotEntry>,
    /// Recorded APT/dpkg package transactions integrated from [`txlog`].
    pub transactions: Vec<TransactionRecord>,
    /// Non-fatal warning if loading transaction history from disk failed.
    pub txlog_warning: Option<String>,
    /// Passive read-only Timeshift detection (Linux Mint OOTB snapshot manager).
    pub timeshift: TimeshiftStatus,
}

impl SnapshotsReport {
    /// Returns `true` when `/` is mounted on Btrfs.
    pub fn is_btrfs_root(&self) -> bool {
        self.root_fs.is_btrfs
    }

    /// Returns `true` when Linux Mint / system Timeshift is configured.
    #[must_use]
    pub const fn is_timeshift_configured(&self) -> bool {
        self.timeshift.configured
    }

    /// Returns `true` when either Snapper or Timeshift is configured on the host.
    #[must_use]
    pub fn has_any_snapshot_tool(&self) -> bool {
        self.backend.is_available() || self.snapper_root_config_present || self.timeshift.configured
    }

    /// Returns a calm summary of Timeshift configuration when installed or configured.
    #[must_use]
    pub fn timeshift_summary(&self) -> Option<String> {
        self.timeshift.summary()
    }

    /// Returns the total number of parsed snapshots (excluding none; snapshot `0` is included if
    /// reported by Snapper).
    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }

    /// Pairs each `post` snapshot that references a known `pre` snapshot into `(pre, post)` pairs,
    /// ordered by `post.number`.
    pub fn pre_post_pairs(&self) -> Vec<(SnapshotEntry, SnapshotEntry)> {
        let by_num: BTreeMap<u64, &SnapshotEntry> =
            self.snapshots.iter().map(|s| (s.number, s)).collect();
        let mut pairs = Vec::new();
        for snap in &self.snapshots {
            if snap.kind == SnapshotType::Post
                && let Some(pre_num) = snap.pre_number
                && let Some(pre) = by_num.get(&pre_num)
            {
                pairs.push(((*pre).clone(), snap.clone()));
            }
        }
        pairs.sort_by_key(|(_, post)| post.number);
        pairs
    }

    /// Returns up to `limit` transactions in their stored order.
    pub fn recent_transactions(&self, limit: usize) -> Vec<&TransactionRecord> {
        self.transactions.iter().take(limit).collect()
    }
}

/// Parses `/proc/self/mountinfo` to identify the `/` filesystem type and Btrfs subvolume.
///
/// Format per `proc_pid_mountinfo(5)`:
/// `mount_id parent_id major:minor root mount_point mount_options [optional...] - fstype source super_options`
pub fn parse_mountinfo_root(mountinfo: &str) -> RootFsInfo {
    let mut fallback: Option<RootFsInfo> = None;
    let mut real: Option<RootFsInfo> = None;

    for line in mountinfo.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((left, right)) = trimmed.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        if left_fields.len() < 5 {
            continue;
        }
        let mount_root = left_fields[3];
        let mount_point = left_fields[4];
        if mount_point != "/" {
            continue;
        }

        let mut right_fields = right.split_whitespace();
        let Some(fstype) = right_fields.next() else {
            continue;
        };
        let _source = right_fields.next();
        let super_opts = right_fields.next().unwrap_or("");

        let is_btrfs = fstype.eq_ignore_ascii_case("btrfs");
        let subvolume = if is_btrfs {
            extract_btrfs_subvolume(mount_root, super_opts)
        } else {
            None
        };

        let info = RootFsInfo {
            fstype: Some(fstype.to_owned()),
            is_btrfs,
            subvolume,
        };

        if fstype == "rootfs" {
            fallback = Some(info);
        } else {
            real = Some(info);
        }
    }

    real.or(fallback).unwrap_or_default()
}

fn extract_btrfs_subvolume(mount_root: &str, super_opts: &str) -> Option<String> {
    for opt in super_opts.split(',') {
        if let Some(val) = opt.strip_prefix("subvol=")
            && !val.is_empty()
        {
            return Some(val.to_owned());
        }
    }
    if !mount_root.is_empty() {
        Some(mount_root.to_owned())
    } else {
        None
    }
}

/// Detects the root filesystem under `root` from `/proc/self/mountinfo` (falling back to
/// `/proc/mounts` if `mountinfo` is absent).
pub fn detect_root_fs_info(root: &SysRoot) -> RootFsInfo {
    if let Ok(text) = std::fs::read_to_string(root.path(PROC_MOUNTINFO)) {
        let info = parse_mountinfo_root(&text);
        if info.fstype.is_some() {
            return info;
        }
    }
    if let Ok(text) = std::fs::read_to_string(root.path("/proc/mounts")) {
        return parse_proc_mounts_root(&text);
    }
    RootFsInfo::default()
}

fn parse_proc_mounts_root(mounts: &str) -> RootFsInfo {
    let mut fallback: Option<RootFsInfo> = None;
    let mut real: Option<RootFsInfo> = None;

    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let Some(_source) = fields.next() else {
            continue;
        };
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };
        let opts = fields.next().unwrap_or("");
        if mount_point != "/" {
            continue;
        }
        let is_btrfs = fstype.eq_ignore_ascii_case("btrfs");
        let subvolume = if is_btrfs {
            extract_btrfs_subvolume("", opts)
        } else {
            None
        };
        let info = RootFsInfo {
            fstype: Some(fstype.to_owned()),
            is_btrfs,
            subvolume,
        };
        if fstype == "rootfs" {
            fallback = Some(info);
        } else {
            real = Some(info);
        }
    }

    real.or(fallback).unwrap_or_default()
}

/// Parses both `snapper list --columns number,type,pre-number,date,cleanup,description` and
/// standard `snapper list` pipe-delimited table output.
pub fn parse_snapper_list(text: &str) -> Vec<SnapshotEntry> {
    let mut entries = Vec::new();
    let mut col_number: Option<usize> = None;
    let mut col_type: Option<usize> = None;
    let mut col_pre: Option<usize> = None;
    let mut col_date: Option<usize> = None;
    let mut col_cleanup: Option<usize> = None;
    let mut col_desc: Option<usize> = None;
    let mut header_col_count: usize = 6;
    let mut header_seen = false;
    let mut table_sep: Option<char> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // Skip table separator lines like "---+--------+-------+..." or UTF-8 box-drawing "───┼───".
        if is_separator_line(line) {
            continue;
        }
        let sep = match table_sep {
            Some(s) if line.contains(s) => s,
            Some(_) => continue,
            None => {
                if line.contains('\u{2502}') && !line.contains('|') {
                    '\u{2502}'
                } else if line.contains('|') && !line.contains('\u{2502}') {
                    '|'
                } else if line.matches('\u{2502}').count() > line.matches('|').count() {
                    '\u{2502}'
                } else if line.contains('|') {
                    '|'
                } else {
                    continue;
                }
            }
        };
        table_sep = Some(sep);

        let cols: Vec<&str> = line.split(sep).map(str::trim).collect();

        if !header_seen {
            if let Some(mapped) = map_header_columns(&cols) {
                col_number = mapped.number;
                col_type = mapped.kind;
                col_pre = mapped.pre;
                col_date = mapped.date;
                col_cleanup = mapped.cleanup;
                col_desc = mapped.description;
                header_col_count = cols.len();
                header_seen = true;
                continue;
            }
            // Fallback if output has no header: assume SNAPPER_COLUMNS order
            // (number, type, pre-number, date, cleanup, description).
            col_number = Some(0);
            col_type = Some(1);
            col_pre = Some(2);
            col_date = Some(3);
            col_cleanup = Some(4);
            col_desc = Some(5);
            header_col_count = 6;
            header_seen = true;
        }

        let Some(num_idx) = col_number else {
            continue;
        };
        let Some(num_str) = cols.get(num_idx).copied() else {
            continue;
        };
        // Strip trailing markers snapper sometimes attaches to snapshot numbers (e.g. "0*", "12+").
        let clean_num = num_str.trim_end_matches(|c: char| !c.is_ascii_digit());
        let Ok(number) = clean_num.parse::<u64>() else {
            continue;
        };

        let kind = col_type
            .and_then(|i| cols.get(i))
            .map(|s| SnapshotType::parse(s))
            .unwrap_or_else(|| SnapshotType::Other(String::new()));

        let pre_number = col_pre
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<u64>().ok());

        let date = col_date
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let cleanup = col_cleanup
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let description = col_desc
            .and_then(|i| {
                if i + 1 == header_col_count && cols.len() > header_col_count {
                    Some(cols[i..].join(" | "))
                } else {
                    cols.get(i).map(|s| s.trim().to_owned())
                }
            })
            .unwrap_or_default();

        entries.push(SnapshotEntry {
            number,
            kind,
            pre_number,
            date,
            cleanup,
            description,
        });
    }

    entries
}

struct HeaderColumns {
    number: Option<usize>,
    kind: Option<usize>,
    pre: Option<usize>,
    date: Option<usize>,
    cleanup: Option<usize>,
    description: Option<usize>,
}

fn map_header_columns(cols: &[&str]) -> Option<HeaderColumns> {
    let mut mapped = HeaderColumns {
        number: None,
        kind: None,
        pre: None,
        date: None,
        cleanup: None,
        description: None,
    };

    for (idx, col) in cols.iter().enumerate() {
        let lower = col.trim().to_ascii_lowercase();
        match lower.as_str() {
            "#" | "number" => mapped.number = Some(idx),
            "type" => mapped.kind = Some(idx),
            "pre #" | "pre-number" | "pre" => mapped.pre = Some(idx),
            "date" => mapped.date = Some(idx),
            "cleanup" => mapped.cleanup = Some(idx),
            "description" => mapped.description = Some(idx),
            _ => {}
        }
    }

    if mapped.number.is_some() && mapped.kind.is_some() {
        Some(mapped)
    } else {
        None
    }
}

fn is_separator_line(line: &str) -> bool {
    !line.is_empty()
        && line.chars().all(|c| {
            matches!(
                c,
                '-' | '+' | '=' | ' ' | '\u{2500}' | '\u{253c}' | '\u{2550}' | '\u{256a}'
            )
        })
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn is_apt_snapper_disabled(root: &SysRoot) -> bool {
    use std::io::Read as _;
    let path = root.path(SNAPPER_DEFAULTS_FILE);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 16 * 1024 {
        return false;
    }
    let Ok(file) = std::fs::File::open(&path) else {
        return false;
    };
    let mut buf = String::new();
    if file.take(16 * 1024).read_to_string(&mut buf).is_err() {
        return false;
    }
    for raw in buf.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == "DISABLE_APT_SNAPSHOT"
        {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if val.eq_ignore_ascii_case("yes") {
                return true;
            }
        }
    }
    false
}

/// Inspects Snapper availability, Btrfs root, `80snapper` APT hook, and combines the result with
/// the supplied `transactions` into a [`SnapshotsReport`].
pub fn inspect(
    runner: &dyn CommandRunner,
    root: &SysRoot,
    transactions: Vec<TransactionRecord>,
) -> SnapshotsReport {
    inspect_config(runner, root, DEFAULT_CONFIG, transactions, None)
}

/// Inspects Snapper availability, Btrfs root, `80snapper` APT hook, and loads up to
/// [`DEFAULT_TXLOG_LIMIT`] transaction records from `txlog_state_dir` via [`txlog::load_history`].
///
/// If reading `txlog_state_dir` fails, the error is recorded in [`SnapshotsReport::txlog_warning`]
/// and the rest of the snapshot inspection still succeeds.
pub fn inspect_with_state_dir(
    runner: &dyn CommandRunner,
    root: &SysRoot,
    txlog_state_dir: &Path,
) -> SnapshotsReport {
    match txlog::load_history(txlog_state_dir, DEFAULT_TXLOG_LIMIT) {
        Ok(records) => inspect_config(runner, root, DEFAULT_CONFIG, records, None),
        Err(warning) => inspect_config(runner, root, DEFAULT_CONFIG, Vec::new(), Some(warning)),
    }
}

/// Passively detects Timeshift installation and `/etc/timeshift/timeshift.json` metadata under
/// `root` without running `timeshift` as a subprocess.
#[must_use]
pub fn detect_timeshift(root: &SysRoot) -> TimeshiftStatus {
    let bin_present = std::fs::symlink_metadata(root.path(TIMESHIFT_BIN))
        .is_ok_and(|m| m.file_type().is_file() || m.file_type().is_symlink());

    let mut config_logical: Option<PathBuf> = None;
    let mut config_text: Option<String> = None;
    for candidate in [TIMESHIFT_CONFIG, TIMESHIFT_LEGACY_CONFIG] {
        let real = root.path(candidate);
        if let Some(text) = read_bounded_regular_file(root, &real, MAX_TIMESHIFT_CONFIG_BYTES) {
            config_logical = Some(PathBuf::from(candidate));
            config_text = Some(text);
            break;
        }
    }

    let installed = bin_present || config_logical.is_some();
    let Some(text) = config_text else {
        return TimeshiftStatus {
            installed,
            ..TimeshiftStatus::default()
        };
    };

    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return TimeshiftStatus {
            installed,
            config_path: config_logical,
            ..TimeshiftStatus::default()
        };
    };

    let parse_ts_bool = |key: &str| -> Option<bool> {
        let v = json.get(key)?;
        if let Some(b) = v.as_bool() {
            return Some(b);
        }
        let s = v.as_str()?.trim();
        if s.eq_ignore_ascii_case("true") || s == "1" {
            Some(true)
        } else if s.eq_ignore_ascii_case("false") || s == "0" {
            Some(false)
        } else {
            None
        }
    };

    let do_first_run = parse_ts_bool("do_first_run").unwrap_or(false);
    let btrfs_mode = parse_ts_bool("btrfs_mode").unwrap_or(false);
    let mode = Some(if btrfs_mode {
        TimeshiftMode::Btrfs
    } else {
        TimeshiftMode::Rsync
    });

    let backup_device_uuid = json
        .get("backup_device_uuid")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut schedules = Vec::new();
    for (key, label) in [
        ("schedule_monthly", "monthly"),
        ("schedule_weekly", "weekly"),
        ("schedule_daily", "daily"),
        ("schedule_hourly", "hourly"),
        ("schedule_boot", "boot"),
    ] {
        if parse_ts_bool(key) == Some(true) {
            schedules.push(label.to_owned());
        }
    }

    let configured =
        !do_first_run && (backup_device_uuid.is_some() || btrfs_mode || !schedules.is_empty());

    TimeshiftStatus {
        installed,
        config_path: config_logical,
        configured,
        mode,
        backup_device_uuid,
        schedules,
    }
}

fn read_bounded_regular_file(root: &SysRoot, path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read as _;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        let root_canon = std::fs::canonicalize(root.base()).ok()?;
        let resolved = std::fs::canonicalize(path).ok()?;
        if !resolved.starts_with(&root_canon) {
            return None;
        }
        let target_meta = std::fs::metadata(&resolved).ok()?;
        if !target_meta.is_file() || target_meta.len() > max_bytes {
            return None;
        }
    } else if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn inspect_config(
    runner: &dyn CommandRunner,
    root: &SysRoot,
    config: &str,
    transactions: Vec<TransactionRecord>,
    txlog_warning: Option<String>,
) -> SnapshotsReport {
    let root_fs = detect_root_fs_info(root);
    let presence = txlog::detect_snapshots(root);
    let hook_disabled = is_apt_snapper_disabled(root);
    let apt_80snapper_hook =
        !hook_disabled && is_regular_non_symlink(&root.path(APT_80SNAPPER_HOOK));
    let snapper_root_config_present = is_regular_non_symlink(&root.path(SNAPPER_ROOT_CONFIG));
    let timeshift = detect_timeshift(root);
    let apt_hook_path = match &presence {
        SnapshotPresence::ExternalAptHook { hook_path }
            if !(hook_disabled && hook_path == Path::new(APT_80SNAPPER_HOOK)) =>
        {
            Some(hook_path.clone())
        }
        _ if apt_80snapper_hook => Some(PathBuf::from(APT_80SNAPPER_HOOK)),
        _ => None,
    };

    let (mut backend, snapshots) = probe_snapper(runner, config, snapper_root_config_present);
    if matches!(backend, SnapshotBackend::Unavailable { .. }) && timeshift.configured {
        if let Some(summary) = timeshift.summary() {
            backend = SnapshotBackend::Unavailable { reason: summary };
        }
    }

    SnapshotsReport {
        backend,
        root_fs,
        apt_80snapper_hook,
        apt_hook_path,
        snapper_root_config_present,
        presence,
        snapshots,
        transactions,
        txlog_warning,
        timeshift,
    }
}

fn probe_snapper(
    runner: &dyn CommandRunner,
    config: &str,
    config_file_present: bool,
) -> (SnapshotBackend, Vec<SnapshotEntry>) {
    let cmd = snapper_list_cmd(config);
    match runner.run(&cmd) {
        Ok(out) => {
            if out.success() && !out.timed_out {
                let entries = parse_snapper_list(&out.stdout_text());
                return (
                    SnapshotBackend::Snapper {
                        config: config.to_owned(),
                    },
                    entries,
                );
            }
            // If `--columns` is unsupported by an older snapper build, fall back to plain `list`.
            let stderr = out.stderr_text();
            if !out.timed_out && is_unsupported_columns_error(&stderr) {
                return probe_snapper_plain(runner, config, config_file_present);
            }
            (classify_snapper_failure(out, config_file_present), Vec::new())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (
            SnapshotBackend::Unavailable {
                reason: "snapper is not installed".to_owned(),
            },
            Vec::new(),
        ),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (
            SnapshotBackend::PermissionDenied {
                detail: format!("snapper: {e}"),
            },
            Vec::new(),
        ),
        Err(e) => (
            SnapshotBackend::Unavailable {
                reason: format!("snapper could not run: {e}"),
            },
            Vec::new(),
        ),
    }
}

fn probe_snapper_plain(
    runner: &dyn CommandRunner,
    config: &str,
    config_file_present: bool,
) -> (SnapshotBackend, Vec<SnapshotEntry>) {
    let cmd = snapper_list_plain_cmd(config);
    match runner.run(&cmd) {
        Ok(out) if out.success() && !out.timed_out => {
            let entries = parse_snapper_list(&out.stdout_text());
            (
                SnapshotBackend::Snapper {
                    config: config.to_owned(),
                },
                entries,
            )
        }
        Ok(out) => (classify_snapper_failure(out, config_file_present), Vec::new()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (
            SnapshotBackend::PermissionDenied {
                detail: format!("snapper: {e}"),
            },
            Vec::new(),
        ),
        Err(e) => (
            SnapshotBackend::Unavailable {
                reason: format!("snapper could not run: {e}"),
            },
            Vec::new(),
        ),
    }
}

fn is_unsupported_columns_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("--columns")
        && (lower.contains("unknown option")
            || lower.contains("unrecognized option")
            || lower.contains("invalid option"))
}

fn classify_snapper_failure(out: Output, config_file_present: bool) -> SnapshotBackend {
    if out.timed_out {
        return SnapshotBackend::Unavailable {
            reason: "snapper list timed out".to_owned(),
        };
    }
    let stderr = out.stderr_text();
    let stdout = out.stdout_text();
    let detail = if !stderr.trim().is_empty() {
        stderr.trim().to_owned()
    } else if !stdout.trim().is_empty() {
        stdout.trim().to_owned()
    } else {
        format!(
            "snapper exited with code {}",
            out.code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_owned())
        )
    };

    let lower = detail.to_ascii_lowercase();
    // On Debian 13/Sid, `/etc/snapper/configs/root` is `0640 root:root`; unprivileged
    // `snapper --no-dbus -c root list` receives EACCES and libsnapper prints
    // `"Config 'root' not found."` even though `/etc/snapper/configs/root` exists on disk.
    if config_file_present && lower.contains("config '") && lower.contains("not found") {
        return SnapshotBackend::PermissionDenied {
            detail: "Listing Snapper snapshots requires administrator read access to /etc/snapper/configs/root."
                .to_owned(),
        };
    }
    if lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("access denied")
        || lower.contains("must be root")
        || lower.contains("only root")
        || lower.contains("no permissions")
    {
        SnapshotBackend::PermissionDenied { detail }
    } else {
        SnapshotBackend::Unavailable { reason: detail }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeRunner, Fixture, TempDir};
    use crate::txlog::{DeltaKind, PackageDelta, TxStatus};
    use std::fs;

    fn fx(stdout: &str, stderr: &str, code: i32) -> Fixture {
        Fixture {
            id: "test".to_owned(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    fn sample_tx(id: &str) -> TransactionRecord {
        TransactionRecord {
            id: id.to_owned(),
            started_utc: "2026-12-04T12:00:00Z".to_owned(),
            finished_utc: Some("2026-12-04T12:01:12Z".to_owned()),
            status: TxStatus::Succeeded,
            snapshot_note: "external apt hook: /etc/apt/apt.conf.d/80snapper".to_owned(),
            deltas: vec![PackageDelta {
                name: "linux-image-amd64".to_owned(),
                arch: Some("amd64".to_owned()),
                old_version: Some("6.12.1-1".to_owned()),
                new_version: Some("6.12.2-1".to_owned()),
                kind: DeltaKind::Upgrade,
            }],
        }
    }

    #[test]
    fn parses_btrfs_and_ext4_mountinfo() {
        let btrfs_mountinfo = "\
22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw
28 1 0:26 /@rootfs / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,ssd,space_cache=v2,subvolid=256,subvol=/@rootfs
31 28 0:26 /@home /home rw,relatime shared:2 - btrfs /dev/nvme0n1p2 rw,ssd,subvol=/@home
";
        let info = parse_mountinfo_root(btrfs_mountinfo);
        assert!(info.is_btrfs);
        assert_eq!(info.fstype.as_deref(), Some("btrfs"));
        assert_eq!(info.subvolume.as_deref(), Some("/@rootfs"));

        let ext4_mountinfo = "\
1 1 0:2 / / rw shared:1 - rootfs rootfs rw
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
";
        let ext4 = parse_mountinfo_root(ext4_mountinfo);
        assert!(!ext4.is_btrfs);
        assert_eq!(ext4.fstype.as_deref(), Some("ext4"));
        assert_eq!(ext4.subvolume, None);
    }

    #[test]
    fn parses_columns_and_standard_snapper_list_outputs() {
        let columns_out = "\
 # | Type   | Pre # | Date                     | Cleanup | Description
---+--------+-------+--------------------------+---------+-----------------------------
 0 | single |       |                          |         | current
 1 | pre    |       | Thu Dec  4 12:00:00 2026 | number  | apt
 2 | post   |     1 | Thu Dec  4 12:01:12 2026 | number  | apt
";
        let entries = parse_snapper_list(columns_out);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].number, 0);
        assert_eq!(entries[0].kind, SnapshotType::Single);
        assert_eq!(entries[0].date, None);
        assert_eq!(entries[0].description, "current");

        assert_eq!(entries[1].number, 1);
        assert_eq!(entries[1].kind, SnapshotType::Pre);
        assert_eq!(entries[1].pre_number, None);
        assert_eq!(entries[1].cleanup.as_deref(), Some("number"));

        assert_eq!(entries[2].number, 2);
        assert_eq!(entries[2].kind, SnapshotType::Post);
        assert_eq!(entries[2].pre_number, Some(1));
        assert_eq!(entries[2].description, "apt");

        let standard_out = "\
 # | Type   | Pre # | Date                     | User | Cleanup | Description | Userdata
---+--------+-------+--------------------------+------+---------+-------------+---------
0* | single |       |                          | root |         | current     |
10 | pre    |       | Thu Dec  4 13:00:00 2026 | root | number  | apt         | important=yes
11 | post   |    10 | Thu Dec  4 13:02:00 2026 | root | number  | apt         | important=yes
";
        let std_entries = parse_snapper_list(standard_out);
        assert_eq!(std_entries.len(), 3);
        assert_eq!(std_entries[0].number, 0);
        assert_eq!(std_entries[1].number, 10);
        assert_eq!(std_entries[2].pre_number, Some(10));
        assert_eq!(std_entries[2].description, "apt");
    }

    #[test]
    fn full_btrfs_snapper_inspection_combines_hook_snapshots_and_txlog() {
        let dir = TempDir::new("snap-full").expect("tempdir");
        fs::create_dir_all(dir.path().join("proc/self")).expect("mkdir proc/self");
        fs::write(
            dir.path().join("proc/self/mountinfo"),
            "28 1 0:26 /@rootfs / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,subvol=/@rootfs\n",
        )
        .expect("write mountinfo");
        fs::create_dir_all(dir.path().join("etc/apt/apt.conf.d")).expect("mkdir apt.conf.d");
        fs::write(
            dir.path().join("etc/apt/apt.conf.d/80snapper"),
            "DPkg::Pre-Invoke { \"/usr/bin/snapper\"; };\n",
        )
        .expect("write 80snapper");
        fs::create_dir_all(dir.path().join("etc/snapper/configs")).expect("mkdir snapper configs");
        fs::write(
            dir.path().join("etc/snapper/configs/root"),
            "SUBVOLUME=\"/\"\nFSTYPE=\"btrfs\"\n",
        )
        .expect("write snapper root config");

        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().on(
            &[
                "snapper",
                "--no-dbus",
                "-c",
                "root",
                "list",
                "--columns",
                SNAPPER_COLUMNS,
            ],
            fx(
                " # | Type   | Pre # | Date                     | Cleanup | Description\n\
                 ---+--------+-------+--------------------------+---------+------------\n\
                  0 | single |       |                          |         | current\n\
                  5 | pre    |       | Thu Dec  4 12:00:00 2026 | number  | apt\n\
                  6 | post   |     5 | Thu Dec  4 12:01:12 2026 | number  | apt\n",
                "",
                0,
            ),
        );

        let report = inspect(&runner, &root, vec![sample_tx("tx-001")]);
        assert!(report.backend.is_available());
        assert!(report.is_btrfs_root());
        assert_eq!(report.root_fs.subvolume.as_deref(), Some("/@rootfs"));
        assert!(report.apt_80snapper_hook);
        assert_eq!(
            report.apt_hook_path,
            Some(PathBuf::from("/etc/apt/apt.conf.d/80snapper"))
        );
        assert!(report.snapper_root_config_present);
        assert_eq!(report.snapshot_count(), 3);
        let pairs = report.pre_post_pairs();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0.number, 5);
        assert_eq!(pairs[0].1.number, 6);
        assert_eq!(report.recent_transactions(5).len(), 1);
        assert_eq!(report.recent_transactions(5)[0].id, "tx-001");
    }

    #[test]
    fn degrades_gracefully_on_permission_denied() {
        let dir = TempDir::new("snap-perm").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().on(
            &[
                "snapper",
                "--no-dbus",
                "-c",
                "root",
                "list",
                "--columns",
                SNAPPER_COLUMNS,
            ],
            fx(
                "",
                "Failure (org.freedesktop.DBus.Error.AccessDenied): Permission denied.\n",
                1,
            ),
        );

        let report = inspect(&runner, &root, vec![sample_tx("tx-002")]);
        assert!(report.backend.is_permission_denied());
        assert!(!report.backend.is_available());
        assert!(report.snapshots.is_empty());
        assert_eq!(report.transactions.len(), 1);
    }

    #[test]
    fn degrades_gracefully_when_snapper_not_installed_on_ext4() {
        let dir = TempDir::new("snap-unavail").expect("tempdir");
        fs::create_dir_all(dir.path().join("proc/self")).expect("mkdir proc/self");
        fs::write(
            dir.path().join("proc/self/mountinfo"),
            "28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n",
        )
        .expect("write mountinfo");

        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().not_installed("snapper");

        let report = inspect(&runner, &root, Vec::new());
        assert!(matches!(report.backend, SnapshotBackend::Unavailable { .. }));
        assert!(!report.is_btrfs_root());
        assert_eq!(report.root_fs.fstype.as_deref(), Some("ext4"));
        assert!(!report.apt_80snapper_hook);
        assert!(report.snapshots.is_empty());
    }

    #[test]
    fn falls_back_to_plain_snapper_list_when_columns_option_unsupported() {
        let dir = TempDir::new("snap-plain-fallback").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new()
            .on(
                &[
                    "snapper",
                    "--no-dbus",
                    "-c",
                    "root",
                    "list",
                    "--columns",
                    SNAPPER_COLUMNS,
                ],
                fx("", "Unknown option '--columns' for command 'list'.\n", 1),
            )
            .on(
                &["snapper", "--no-dbus", "-c", "root", "list"],
                fx(
                    " # | Type   | Pre # | Date | User | Cleanup | Description | Userdata\n\
                     ---+--------+-------+------+------+---------+-------------+---------\n\
                      0 | single |       |      | root |         | current     |\n",
                    "",
                    0,
                ),
            );

        let report = inspect(&runner, &root, Vec::new());
        assert!(report.backend.is_available());
        assert_eq!(report.snapshot_count(), 1);
        assert_eq!(report.snapshots[0].description, "current");
    }

    #[test]
    fn inspect_with_state_dir_loads_persisted_txlog_records() {
        let dir = TempDir::new("snap-txlog-dir").expect("tempdir");
        let root_dir = dir.path().join("sysroot");
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&root_dir).expect("mkdir sysroot");
        txlog::append_record(&state_dir, &sample_tx("tx-100")).expect("append tx-100");
        txlog::append_record(&state_dir, &sample_tx("tx-101")).expect("append tx-101");

        let root = SysRoot::at(&root_dir);
        let runner = FakeRunner::new().not_installed("snapper");

        let report = inspect_with_state_dir(&runner, &root, &state_dir);
        assert!(report.txlog_warning.is_none());
        assert_eq!(report.transactions.len(), 2);
        // txlog::load_history returns newest first.
        assert_eq!(report.transactions[0].id, "tx-101");
        assert_eq!(report.transactions[1].id, "tx-100");
    }

    #[test]
    fn unprivileged_snapper_config_not_found_with_present_config_is_permission_denied() {
        let dir = TempDir::new("snap-eaccess-config").expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/snapper/configs")).expect("mkdir configs");
        fs::write(
            dir.path().join("etc/snapper/configs/root"),
            "SUBVOLUME=\"/\"\n",
        )
        .expect("write root config");

        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().on(
            &[
                "snapper",
                "--no-dbus",
                "-c",
                "root",
                "list",
                "--columns",
                SNAPPER_COLUMNS,
            ],
            fx("", "Config 'root' not found.\n", 1),
        );

        let report = inspect(&runner, &root, Vec::new());
        assert!(report.snapper_root_config_present);
        assert!(report.backend.is_permission_denied());
    }

    #[test]
    fn disable_apt_snapshot_in_etc_default_snapper_suppresses_80snapper_hook() {
        let dir = TempDir::new("snap-disabled-default").expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/apt/apt.conf.d")).expect("mkdir apt.conf.d");
        fs::write(
            dir.path().join("etc/apt/apt.conf.d/80snapper"),
            "DPkg::Pre-Invoke { \"/usr/bin/snapper\"; };\n",
        )
        .expect("write 80snapper");
        fs::create_dir_all(dir.path().join("etc/default")).expect("mkdir etc/default");
        fs::write(
            dir.path().join("etc/default/snapper"),
            "# Debian snapper defaults\nDISABLE_APT_SNAPSHOT=\"yes\"\n",
        )
        .expect("write default/snapper");

        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().not_installed("snapper");
        let report = inspect(&runner, &root, Vec::new());
        assert!(!report.apt_80snapper_hook);
        assert_eq!(report.apt_hook_path, None);
    }

    #[test]
    fn parse_snapper_list_preserves_pipe_in_description_and_box_drawing_borders() {
        let utf8_table = "\
 # │ Type     │ Pre # │ Date                     │ Cleanup │ Description
───┼──────────┼───────┼──────────────────────────┼─────────┼──────────────────────
 7 │ timeline │       │ Fri Dec  5 09:00:00 2026 │ timeline│ apt | kernel | mesa
";
        let entries = parse_snapper_list(utf8_table);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].number, 7);
        assert_eq!(entries[0].kind.as_str(), "timeline");
        assert_eq!(entries[0].description, "apt | kernel | mesa");
    }
}
