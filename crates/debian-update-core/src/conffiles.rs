//! Post-upgrade configuration file scanner, classifier, redactor, and safe action planner (D26).
//!
//! Strictly read-only: scans `/etc` under a [`SysRoot`] for dpkg/ucf configuration artifacts
//! (`.dpkg-dist`, `.dpkg-old`, `.dpkg-new`, `.ucf-dist`, `.ucf-old`, `.ucf-new`), classifies them
//! into display priority groups, redacts sensitive security files without ever opening or reading
//! them, optionally resolves owning packages via `dpkg-query -S --`, and validates safe action
//! plans without touching the file system.

use crate::dpkg::{DPKG_QUERY, QUERY_TIMEOUT};
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Maximum directory depth walked beneath `/etc`.
pub const MAX_SCAN_DEPTH: usize = 12;

/// Maximum directory entries visited during a single `/etc` scan.
pub const MAX_SCAN_ENTRIES: usize = 10_000;

/// Maximum file size (bytes) read for a non-sensitive diff preview (256 KiB).
pub const MAX_DIFF_FILE_BYTES: u64 = 256 * 1024;

/// Maximum number of diff lines emitted in [`DiffPreview::Diff`].
pub const MAX_DIFF_LINES: usize = 200;

/// Maximum `base_lines * artifact_lines` cell budget for LCS diffing before falling back.
const MAX_LCS_CELLS: usize = 200_000;

/// Known dpkg/ucf configuration file artifact suffixes.
const SUFFIXES: &[(&str, ArtifactKind)] = &[
    (".dpkg-dist", ArtifactKind::DpkgDist),
    (".dpkg-old", ArtifactKind::DpkgOld),
    (".dpkg-new", ArtifactKind::DpkgNew),
    (".ucf-dist", ArtifactKind::UcfDist),
    (".ucf-old", ArtifactKind::UcfOld),
    (".ucf-new", ArtifactKind::UcfNew),
];

/// Which dpkg or ucf suffix created a configuration artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactKind {
    /// `.dpkg-dist` — package's new default saved when the user kept their own file.
    DpkgDist,
    /// `.dpkg-old` — backup of the user's previous file saved when the package version was taken.
    DpkgOld,
    /// `.dpkg-new` — unpacked package version not yet installed into place.
    DpkgNew,
    /// `.ucf-dist` — ucf package default saved when the user kept their own file.
    UcfDist,
    /// `.ucf-old` — ucf backup of the user's previous file.
    UcfOld,
    /// `.ucf-new` — ucf new version not yet installed into place.
    UcfNew,
}

impl ArtifactKind {
    /// The literal file name suffix for this artifact kind.
    pub fn suffix(self) -> &'static str {
        match self {
            ArtifactKind::DpkgDist => ".dpkg-dist",
            ArtifactKind::DpkgOld => ".dpkg-old",
            ArtifactKind::DpkgNew => ".dpkg-new",
            ArtifactKind::UcfDist => ".ucf-dist",
            ArtifactKind::UcfOld => ".ucf-old",
            ArtifactKind::UcfNew => ".ucf-new",
        }
    }

    /// True for `.dpkg-dist` and `.ucf-dist`.
    pub fn is_dist(self) -> bool {
        matches!(self, ArtifactKind::DpkgDist | ArtifactKind::UcfDist)
    }

    /// True for `.dpkg-old` and `.ucf-old`.
    pub fn is_old(self) -> bool {
        matches!(self, ArtifactKind::DpkgOld | ArtifactKind::UcfOld)
    }

    /// True for `.dpkg-new` and `.ucf-new`.
    pub fn is_new(self) -> bool {
        matches!(self, ArtifactKind::DpkgNew | ArtifactKind::UcfNew)
    }
}

/// Display priority group for configuration artifacts (ordered from highest to lowest priority).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConffileGroup {
    /// Sensitive authentication/access files and SSH configuration.
    AuthAndAccess,
    /// Bootloader, initramfs, kernel, and mount configuration.
    Boot,
    /// Networking, DNS, and firewall configuration.
    Network,
    /// System services, timers, apt, needrestart, and sysctl.
    Services,
    /// Display managers, desktop sessions, audio, and toolkits.
    Desktop,
    /// Everything else under `/etc`.
    Other,
}

/// Suggested next step for a configuration artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recommendation {
    /// Keep the current active file and remove the extra artifact when ready.
    KeepMine,
    /// Switch to the newer package version (backing up the current file first).
    TakeNew,
    /// Review the differences and merge changes manually.
    ReviewMerge,
    /// Remove an obsolete backup left behind after taking a newer file.
    CleanOldBackup,
}

/// Safe preview of the difference between the active base file and the artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffPreview {
    /// Path is sensitive; neither file was opened or read.
    Redacted,
    /// Both files exist, are non-sensitive UTF-8 text, and have identical contents.
    Identical,
    /// Bounded line-based diff (`-` base, `+` artifact).
    Diff(String),
    /// The active base file does not exist.
    BaseMissing,
    /// Either file contains NUL bytes or invalid UTF-8.
    Binary,
    /// Either file exceeds [`MAX_DIFF_FILE_BYTES`].
    TooLarge,
    /// A file could not be read safely (permission denied, non-regular file, invalid path).
    Unreadable(String),
}

/// One discovered configuration artifact under `/etc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConffileEntry {
    /// Logical path to the artifact (always `/etc/...`).
    pub artifact_path: PathBuf,
    /// Logical path to the active base file (always `/etc/...`).
    pub base_path: PathBuf,
    /// Whether the active base file exists under the scanned [`SysRoot`].
    pub base_exists: bool,
    /// Which dpkg/ucf suffix was found.
    pub kind: ArtifactKind,
    /// Priority display group.
    pub group: ConffileGroup,
    /// True when either path matches [`is_sensitive_path`].
    pub sensitive: bool,
    /// Owning Debian package(s) from `dpkg-query -S`, if resolved.
    pub owner: Option<String>,
    /// Suggested action for this entry.
    pub recommendation: Recommendation,
    /// One-sentence plain English explanation (no emoji).
    pub reason: String,
}

/// Entries belonging to a single [`ConffileGroup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConffileGroupSummary {
    /// The priority group.
    pub group: ConffileGroup,
    /// Entries in this group, sorted by `artifact_path`.
    pub entries: Vec<ConffileEntry>,
}

/// Result of scanning `/etc` for configuration artifacts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConffileScan {
    /// Discovered configuration artifacts, sorted by `artifact_path`.
    pub entries: Vec<ConffileEntry>,
    /// Non-fatal warnings encountered during scanning or owner lookup.
    pub warnings: Vec<String>,
}

impl ConffileScan {
    /// Groups entries by [`ConffileGroup`] in priority order (`AuthAndAccess` first, `Other` last).
    pub fn grouped(&self) -> Vec<ConffileGroupSummary> {
        let mut by_group: BTreeMap<ConffileGroup, Vec<ConffileEntry>> = BTreeMap::new();
        for entry in &self.entries {
            by_group.entry(entry.group).or_default().push(entry.clone());
        }
        by_group
            .into_iter()
            .map(|(group, mut entries)| {
                entries.sort_by(|a, b| a.artifact_path.cmp(&b.artifact_path));
                ConffileGroupSummary { group, entries }
            })
            .collect()
    }
}

/// User decision for a configuration artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Keep the active file and remove the `.dpkg-dist` / `.ucf-dist` (or `.new`) artifact.
    KeepMine,
    /// Replace the active file with the `.dpkg-dist` / `.ucf-dist` artifact after backing up the current file.
    TakeNew,
    /// Remove an old `.dpkg-old` / `.ucf-old` backup artifact.
    RemoveOldBackup,
    /// Leave both files untouched.
    LeaveAlone,
}

/// Validated, pure description of the file operation to perform (never executed by this module).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlannedAction {
    /// Keep the current active file and remove only the artifact.
    KeepMineRemoveArtifact {
        /// Logical `/etc/...` path of the artifact to remove.
        artifact_path: PathBuf,
    },
    /// Back up `base_path` to `backup_path`, then install `artifact_path` in place of `base_path`.
    TakeNewWithBackup {
        /// Logical `/etc/...` path of the active file.
        base_path: PathBuf,
        /// Logical `/etc/...` path of the `.dpkg-dist` / `.ucf-dist` file.
        artifact_path: PathBuf,
        /// Logical `/etc/...` path of the backup target (verified not to exist yet).
        backup_path: PathBuf,
    },
    /// Remove an obsolete `.dpkg-old` / `.ucf-old` backup file.
    RemoveOldBackup {
        /// Logical `/etc/...` path of the old backup artifact to remove.
        artifact_path: PathBuf,
    },
    /// Do nothing.
    LeaveAlone,
}

/// Returns `true` when `logical_path` refers to a sensitive security, credential, or access-control
/// file under `/etc` whose contents must never be opened, read, or displayed in diffs.
pub fn is_sensitive_path(logical_path: &Path) -> bool {
    if is_sensitive_raw(logical_path) {
        return true;
    }
    if let Some((base, _)) = split_artifact_path(logical_path) {
        return is_sensitive_raw(&base);
    }
    false
}

fn is_sensitive_raw(logical_path: &Path) -> bool {
    let Ok(rel) = logical_path.strip_prefix("/etc") else {
        return false;
    };
    let rel_str = rel.to_string_lossy();
    if rel_str.is_empty() {
        return false;
    }

    // Directories containing authentication, privilege, or security policies.
    if rel_str.starts_with("pam.d/")
        || rel_str.starts_with("sudoers.d/")
        || rel_str.starts_with("security/")
        || rel_str.starts_with("polkit-1/")
        || rel_str.starts_with("ssh/ssh_host_")
    {
        return true;
    }

    // Exact top-level files.
    if rel_str == "sudoers" || rel_str == "login.defs" {
        return true;
    }

    // Top-level account/password databases and their backups/artifacts.
    if !rel_str.contains('/')
        && (rel_str.starts_with("passwd")
            || rel_str.starts_with("shadow")
            || rel_str.starts_with("gshadow")
            || rel_str.starts_with("group")
            || rel_str.starts_with("subuid")
            || rel_str.starts_with("subgid"))
    {
        return true;
    }

    // Any private key or PEM file anywhere under /etc.
    let lower = rel_str.to_ascii_lowercase();
    if lower.ends_with(".key") || lower.ends_with(".pem") {
        return true;
    }

    false
}

/// Classifies a logical `/etc/...` base path into its display priority [`ConffileGroup`].
fn classify_group(base_path: &Path, sensitive: bool) -> ConffileGroup {
    if sensitive {
        return ConffileGroup::AuthAndAccess;
    }
    let Ok(rel) = base_path.strip_prefix("/etc") else {
        return ConffileGroup::Other;
    };
    let rel_str = rel.to_string_lossy();

    if rel_str.starts_with("ssh/") {
        return ConffileGroup::AuthAndAccess;
    }

    if rel_str.starts_with("default/grub")
        || rel_str.starts_with("grub.d/")
        || rel_str.starts_with("initramfs-tools/")
        || rel_str.starts_with("dracut.conf")
        || rel_str == "fstab"
        || rel_str == "crypttab"
        || rel_str.starts_with("kernel/")
    {
        return ConffileGroup::Boot;
    }

    if rel_str.starts_with("NetworkManager/")
        || rel_str.starts_with("systemd/network/")
        || rel_str.starts_with("netplan/")
        || rel_str.starts_with("nftables")
        || rel_str.starts_with("ufw/")
        || rel_str == "hosts"
        || rel_str == "resolv.conf"
    {
        return ConffileGroup::Network;
    }

    if rel_str.starts_with("systemd/system/")
        || rel_str.starts_with("cron")
        || rel_str.starts_with("logrotate")
        || rel_str.starts_with("apt/")
        || rel_str.starts_with("needrestart/")
        || rel_str.starts_with("sysctl")
    {
        return ConffileGroup::Services;
    }

    if rel_str.starts_with("xdg/")
        || rel_str.starts_with("sddm")
        || rel_str.starts_with("gdm")
        || rel_str.starts_with("lightdm/")
        || rel_str.starts_with("pipewire/")
        || rel_str.starts_with("wireplumber/")
        || rel_str.starts_with("pulse/")
        || rel_str.starts_with("gtk")
    {
        return ConffileGroup::Desktop;
    }

    ConffileGroup::Other
}

/// Splits a logical path into `(base_path, kind)` if its file name ends with a known suffix.
fn split_artifact_path(logical_path: &Path) -> Option<(PathBuf, ArtifactKind)> {
    let name = logical_path.file_name()?.to_str()?;
    for &(suffix, kind) in SUFFIXES {
        if let Some(stem) = name.strip_suffix(suffix)
            && !stem.is_empty()
        {
            return Some((logical_path.with_file_name(stem), kind));
        }
    }
    None
}

/// Validates that `logical_path` is strictly under `/etc` with only normal path components after
/// `/etc` (no `..`, no `.`, no prefix tricks like `/etc2`, no NUL bytes).
fn validate_etc_path(logical_path: &Path) -> Result<(), String> {
    if logical_path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err("path contains a NUL byte".to_owned());
    }
    let mut comps = logical_path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::RootDir), Some(Component::Normal(first))) if first == "etc" => {}
        _ => {
            return Err(format!(
                "path must stay strictly under /etc: {}",
                logical_path.display()
            ));
        }
    }
    let mut saw_child = false;
    for comp in comps {
        match comp {
            Component::Normal(_) => saw_child = true,
            _ => {
                return Err(format!(
                    "path contains disallowed component: {}",
                    logical_path.display()
                ));
            }
        }
    }
    if !saw_child {
        return Err(format!(
            "path must point to a file beneath /etc: {}",
            logical_path.display()
        ));
    }
    Ok(())
}

/// Validates a backup timestamp/stamp string (no path separators, `..`, NUL, or control chars).
fn validate_stamp(stamp: &str) -> Result<(), String> {
    if stamp.is_empty() {
        return Err("backup stamp must not be empty".to_owned());
    }
    if stamp == "." || stamp.contains("..") || stamp.contains('/') || stamp.contains('\\') {
        return Err(format!(
            "backup stamp contains disallowed characters: {stamp:?}"
        ));
    }
    if !stamp
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "backup stamp contains invalid characters: {stamp:?}"
        ));
    }
    Ok(())
}

/// Scans `root.path("/etc")` without following symlinks for dpkg/ucf configuration artifacts.
pub fn scan(root: &SysRoot) -> ConffileScan {
    let mut result = ConffileScan::default();
    let etc_real = root.path("/etc");
    let etc_logical = PathBuf::from("/etc");

    match fs::symlink_metadata(&etc_real) {
        Ok(meta) if meta.file_type().is_symlink() => {
            result
                .warnings
                .push("skipped /etc because it is a symbolic link".to_owned());
            return result;
        }
        Ok(meta) if !meta.is_dir() => {
            result
                .warnings
                .push("skipped /etc because it is not a directory".to_owned());
            return result;
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return result,
        Err(e) => {
            result.warnings.push(format!("could not inspect /etc: {e}"));
            return result;
        }
    }

    let mut visited: usize = 0;
    let mut depth_warned = false;
    let mut limit_warned = false;

    walk_etc(
        root,
        &etc_real,
        &etc_logical,
        0,
        &mut visited,
        &mut depth_warned,
        &mut limit_warned,
        &mut result,
    );

    result
        .entries
        .sort_by(|a, b| a.artifact_path.cmp(&b.artifact_path));
    result
}

#[allow(clippy::too_many_arguments)]
fn walk_etc(
    root: &SysRoot,
    real_dir: &Path,
    logical_dir: &Path,
    depth: usize,
    visited: &mut usize,
    depth_warned: &mut bool,
    limit_warned: &mut bool,
    out: &mut ConffileScan,
) {
    let read_dir = match fs::read_dir(real_dir) {
        Ok(rd) => rd,
        Err(e) => {
            out.warnings
                .push(format!("could not read {}: {e}", logical_dir.display()));
            return;
        }
    };

    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for item in read_dir {
        match item {
            Ok(dir_entry) => names.push(dir_entry.file_name()),
            Err(e) => out.warnings.push(format!(
                "error reading entry in {}: {e}",
                logical_dir.display()
            )),
        }
    }
    names.sort();

    for name in names {
        if *visited >= MAX_SCAN_ENTRIES {
            if !*limit_warned {
                *limit_warned = true;
                out.warnings.push(format!(
                    "stopped scanning /etc after visiting {MAX_SCAN_ENTRIES} entries"
                ));
            }
            return;
        }
        *visited += 1;

        let real_child = real_dir.join(&name);
        let logical_child = logical_dir.join(&name);

        let meta = match fs::symlink_metadata(&real_child) {
            Ok(m) => m,
            Err(e) => {
                out.warnings.push(format!(
                    "could not inspect {}: {e}",
                    logical_child.display()
                ));
                continue;
            }
        };

        // Never follow symlinks: prevents loops and sysroot escapes.
        if meta.file_type().is_symlink() {
            continue;
        }

        if meta.is_dir() {
            if depth >= MAX_SCAN_DEPTH {
                if !*depth_warned {
                    *depth_warned = true;
                    out.warnings.push(format!(
                        "skipped subdirectories deeper than {MAX_SCAN_DEPTH} levels under /etc"
                    ));
                }
                continue;
            }
            walk_etc(
                root,
                &real_child,
                &logical_child,
                depth + 1,
                visited,
                depth_warned,
                limit_warned,
                out,
            );
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        let Some((base_path, kind)) = split_artifact_path(&logical_child) else {
            continue;
        };

        let sensitive = is_sensitive_path(&logical_child) || is_sensitive_path(&base_path);
        let group = classify_group(&base_path, sensitive);
        let base_exists = fs::symlink_metadata(root.path(&base_path)).is_ok();

        let identical_non_sensitive = if !sensitive && base_exists && kind.is_dist() {
            matches!(
                compare_non_sensitive_files(root, &base_path, &logical_child),
                FileComparison::Identical
            )
        } else {
            false
        };

        let (recommendation, reason) =
            recommend(kind, sensitive, base_exists, identical_non_sensitive);

        out.entries.push(ConffileEntry {
            artifact_path: logical_child,
            base_path,
            base_exists,
            kind,
            group,
            sensitive,
            owner: None,
            recommendation,
            reason,
        });
    }
}

/// Recommends a safe next step and a single plain-English sentence explaining why.
///
/// Rules:
/// - `.dpkg-old` / `.ucf-old`: [`Recommendation::CleanOldBackup`] for non-sensitive files;
///   [`Recommendation::KeepMine`] for sensitive security files so they are not removed blindly.
/// - `.dpkg-new` / `.ucf-new`: [`Recommendation::ReviewMerge`].
/// - `.dpkg-dist` / `.ucf-dist`: [`Recommendation::KeepMine`] if sensitive (never risk locking the
///   user out) or if identical to the current file; otherwise [`Recommendation::ReviewMerge`].
fn recommend(
    kind: ArtifactKind,
    sensitive: bool,
    base_exists: bool,
    identical_non_sensitive: bool,
) -> (Recommendation, String) {
    match kind {
        ArtifactKind::DpkgOld | ArtifactKind::UcfOld => {
            if sensitive {
                (
                    Recommendation::KeepMine,
                    "This backup belongs to a sensitive security file, so keep your current settings and review carefully before removing it.".to_owned(),
                )
            } else {
                (
                    Recommendation::CleanOldBackup,
                    "This is an old backup left over after an update and can be removed once everything works normally.".to_owned(),
                )
            }
        }
        ArtifactKind::DpkgNew | ArtifactKind::UcfNew => {
            if sensitive {
                (
                    Recommendation::ReviewMerge,
                    "A newer version of this security file was saved separately, so keep your current file until you review the changes.".to_owned(),
                )
            } else {
                (
                    Recommendation::ReviewMerge,
                    "A newer package version of this file was saved alongside yours, so review the differences before replacing anything.".to_owned(),
                )
            }
        }
        ArtifactKind::DpkgDist | ArtifactKind::UcfDist => {
            if sensitive {
                (
                    Recommendation::KeepMine,
                    "This is a sensitive security or login file, so keep your current version to avoid losing access.".to_owned(),
                )
            } else if !base_exists {
                (
                    Recommendation::ReviewMerge,
                    "The active configuration file is missing, so review this package default before deciding whether to restore it.".to_owned(),
                )
            } else if identical_non_sensitive {
                (
                    Recommendation::KeepMine,
                    "This package copy matches your current file, so you can keep yours and remove the extra copy.".to_owned(),
                )
            } else {
                (
                    Recommendation::ReviewMerge,
                    "Your file differs from the newer package version, so review the differences before deciding which to keep.".to_owned(),
                )
            }
        }
    }
}

/// Scans `/etc` under `root` and resolves owning Debian packages via `dpkg-query -S -- <paths>`.
pub fn scan_with_owners(root: &SysRoot, runner: &dyn CommandRunner) -> ConffileScan {
    let mut result = scan(root);
    if result.entries.is_empty() {
        return result;
    }

    let unique_paths: BTreeSet<String> = result
        .entries
        .iter()
        .filter_map(|e| e.base_path.to_str().map(str::to_owned))
        .collect();

    if unique_paths.is_empty() {
        return result;
    }

    let cmd = Cmd::parsed(DPKG_QUERY)
        .args(["-S", "--"])
        .args(unique_paths.iter().map(String::as_str))
        .timeout(QUERY_TIMEOUT);

    let out = match runner.run(&cmd) {
        Ok(o) => o,
        Err(e) => {
            result
                .warnings
                .push(format!("could not look up package owners: {e}"));
            return result;
        }
    };

    if out.timed_out {
        result
            .warnings
            .push("package owner lookup timed out".to_owned());
        return result;
    }

    // Note: dpkg-query -S exits 1 if even one queried path is unowned, while still printing
    // matches for owned paths on stdout. Always parse stdout.
    let owners = parse_dpkg_search(&out.stdout_text());
    for entry in &mut result.entries {
        entry.owner = owners.get(&entry.base_path).cloned();
    }

    result
}

/// Parses `dpkg-query -S` output lines (`pkg: /etc/foo` or `pkg1, pkg2: /etc/foo`).
fn parse_dpkg_search(text: &str) -> BTreeMap<PathBuf, String> {
    let mut owners = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("diversion ")
            || trimmed.starts_with("local diversion ")
        {
            continue;
        }
        let Some((pkg_part, path_part)) = trimmed.split_once(": ") else {
            continue;
        };
        let pkg = pkg_part.trim();
        let path = path_part.trim();
        if !pkg.is_empty() && path.starts_with('/') {
            owners.insert(PathBuf::from(path), pkg.to_owned());
        }
    }
    owners
}

/// Produces a safe diff preview between `entry.base_path` and `entry.artifact_path`.
///
/// **Security invariant:** whenever `entry.sensitive` is true or [`is_sensitive_path`] matches
/// either path, this returns [`DiffPreview::Redacted`] immediately without opening, stating, or
/// reading either file.
pub fn diff_preview(root: &SysRoot, entry: &ConffileEntry) -> DiffPreview {
    if entry.sensitive
        || is_sensitive_path(&entry.artifact_path)
        || is_sensitive_path(&entry.base_path)
    {
        return DiffPreview::Redacted;
    }

    if let Err(msg) = validate_etc_path(&entry.base_path) {
        return DiffPreview::Unreadable(msg);
    }
    if let Err(msg) = validate_etc_path(&entry.artifact_path) {
        return DiffPreview::Unreadable(msg);
    }

    match compare_non_sensitive_files(root, &entry.base_path, &entry.artifact_path) {
        FileComparison::BaseMissing => DiffPreview::BaseMissing,
        FileComparison::Binary => DiffPreview::Binary,
        FileComparison::TooLarge => DiffPreview::TooLarge,
        FileComparison::Unreadable(msg) => DiffPreview::Unreadable(msg),
        FileComparison::Identical => DiffPreview::Identical,
        FileComparison::Different { base, artifact } => {
            DiffPreview::Diff(build_line_diff(&base, &artifact))
        }
    }
}

enum FileComparison {
    BaseMissing,
    Binary,
    TooLarge,
    Unreadable(String),
    Identical,
    Different { base: String, artifact: String },
}

enum BoundedRead {
    NotFound,
    TooLarge,
    Binary,
    Unreadable(String),
    Text(String),
}

fn read_bounded_utf8(path: &Path) -> BoundedRead {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return BoundedRead::NotFound,
        Err(e) => return BoundedRead::Unreadable(e.to_string()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return BoundedRead::Unreadable("not a regular file".to_owned());
    }
    if meta.len() > MAX_DIFF_FILE_BYTES {
        return BoundedRead::TooLarge;
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return BoundedRead::NotFound,
        Err(e) => return BoundedRead::Unreadable(e.to_string()),
    };

    let mut buf = Vec::new();
    if let Err(e) = file.take(MAX_DIFF_FILE_BYTES + 1).read_to_end(&mut buf) {
        return BoundedRead::Unreadable(e.to_string());
    }
    if buf.len() as u64 > MAX_DIFF_FILE_BYTES {
        return BoundedRead::TooLarge;
    }
    if buf.contains(&0) {
        return BoundedRead::Binary;
    }
    match String::from_utf8(buf) {
        Ok(text) => BoundedRead::Text(text),
        Err(_) => BoundedRead::Binary,
    }
}

fn compare_non_sensitive_files(
    root: &SysRoot,
    base_logical: &Path,
    artifact_logical: &Path,
) -> FileComparison {
    let base_text = match read_bounded_utf8(&root.path(base_logical)) {
        BoundedRead::NotFound => return FileComparison::BaseMissing,
        BoundedRead::TooLarge => return FileComparison::TooLarge,
        BoundedRead::Binary => return FileComparison::Binary,
        BoundedRead::Unreadable(e) => return FileComparison::Unreadable(e),
        BoundedRead::Text(t) => t,
    };

    let artifact_text = match read_bounded_utf8(&root.path(artifact_logical)) {
        BoundedRead::NotFound => {
            return FileComparison::Unreadable("artifact file not found".to_owned());
        }
        BoundedRead::TooLarge => return FileComparison::TooLarge,
        BoundedRead::Binary => return FileComparison::Binary,
        BoundedRead::Unreadable(e) => return FileComparison::Unreadable(e),
        BoundedRead::Text(t) => t,
    };

    if base_text == artifact_text {
        FileComparison::Identical
    } else {
        FileComparison::Different {
            base: base_text,
            artifact: artifact_text,
        }
    }
}

/// Builds a bounded line-based diff (`-` removed from base, `+` added by artifact).
fn build_line_diff(base: &str, artifact: &str) -> String {
    let a: Vec<&str> = base.lines().collect();
    let b: Vec<&str> = artifact.lines().collect();

    // Trim identical prefix and suffix lines first.
    let mut prefix = 0;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut a_end = a.len();
    let mut b_end = b.len();
    while a_end > prefix && b_end > prefix && a[a_end - 1] == b[b_end - 1] {
        a_end -= 1;
        b_end -= 1;
    }

    let a_mid = &a[prefix..a_end];
    let b_mid = &b[prefix..b_end];

    let mut diff_lines: Vec<String> = Vec::new();
    let mut truncated = false;

    if a_mid.len().saturating_mul(b_mid.len()) <= MAX_LCS_CELLS {
        let m = a_mid.len();
        let n = b_mid.len();
        let mut dp = vec![vec![0u32; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if a_mid[i] == b_mid[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < m || j < n {
            if i < m && j < n && a_mid[i] == b_mid[j] {
                i += 1;
                j += 1;
            } else if i < m && (j == n || dp[i + 1][j] >= dp[i][j + 1]) {
                if !push_bounded(&mut diff_lines, format!("-{}", a_mid[i])) {
                    truncated = true;
                    break;
                }
                i += 1;
            } else {
                if !push_bounded(&mut diff_lines, format!("+{}", b_mid[j])) {
                    truncated = true;
                    break;
                }
                j += 1;
            }
        }
    } else {
        for line in a_mid {
            if !push_bounded(&mut diff_lines, format!("-{line}")) {
                truncated = true;
                break;
            }
        }
        if !truncated {
            for line in b_mid {
                if !push_bounded(&mut diff_lines, format!("+{line}")) {
                    truncated = true;
                    break;
                }
            }
        }
    }

    if truncated {
        diff_lines.push("... (diff truncated)".to_owned());
    }

    diff_lines.join("\n")
}

fn push_bounded(lines: &mut Vec<String>, line: String) -> bool {
    if lines.len() >= MAX_DIFF_LINES {
        return false;
    }
    lines.push(line);
    true
}

/// Purely validates a user's [`Choice`] for `entry` and returns the [`PlannedAction`] to take.
///
/// Never modifies the file system. Enforces:
/// - Both `artifact_path` and `base_path` stay strictly under `/etc` with `Component::Normal` only.
/// - `artifact_path` matches `base_path` + `entry.kind.suffix()`.
/// - `Choice::TakeNew` is allowed ONLY on `.dpkg-dist` / `.ucf-dist` (refused on `.old` / `.new`).
/// - `Choice::RemoveOldBackup` is allowed ONLY on `.dpkg-old` / `.ucf-old`.
/// - Backup `stamp` is non-empty and free of path separators or `..`.
/// - Computed `backup_path` does not already exist under `root`.
pub fn plan_action(
    root: &SysRoot,
    entry: &ConffileEntry,
    choice: Choice,
    stamp: &str,
) -> Result<PlannedAction, String> {
    validate_etc_path(&entry.artifact_path)?;
    validate_etc_path(&entry.base_path)?;

    let Some((expected_base, parsed_kind)) = split_artifact_path(&entry.artifact_path) else {
        return Err(format!(
            "artifact path does not have a known dpkg/ucf suffix: {}",
            entry.artifact_path.display()
        ));
    };
    if parsed_kind != entry.kind || expected_base != entry.base_path {
        return Err(format!(
            "artifact path {} does not match base path {} and kind {:?}",
            entry.artifact_path.display(),
            entry.base_path.display(),
            entry.kind
        ));
    }

    match choice {
        Choice::LeaveAlone => Ok(PlannedAction::LeaveAlone),
        Choice::KeepMine => {
            if entry.kind.is_old() {
                return Err(
                    "cannot use KeepMine on an old backup artifact; use RemoveOldBackup instead"
                        .to_owned(),
                );
            }
            Ok(PlannedAction::KeepMineRemoveArtifact {
                artifact_path: entry.artifact_path.clone(),
            })
        }
        Choice::RemoveOldBackup => {
            if !entry.kind.is_old() {
                return Err(format!(
                    "RemoveOldBackup is only valid for .dpkg-old/.ucf-old artifacts, not {}",
                    entry.kind.suffix()
                ));
            }
            Ok(PlannedAction::RemoveOldBackup {
                artifact_path: entry.artifact_path.clone(),
            })
        }
        Choice::TakeNew => {
            if !entry.kind.is_dist() {
                return Err(format!(
                    "TakeNew is only valid for .dpkg-dist/.ucf-dist artifacts, not {}",
                    entry.kind.suffix()
                ));
            }
            validate_stamp(stamp)?;

            let base_name = entry
                .base_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| "base path has an invalid file name".to_owned())?;
            let backup_name = format!("{base_name}.debian-update-bak-{stamp}");
            let backup_path = entry.base_path.with_file_name(backup_name);
            validate_etc_path(&backup_path)?;

            match fs::symlink_metadata(root.path(&backup_path)) {
                Ok(_) => {
                    return Err(format!(
                        "backup target already exists and will not be overwritten: {}",
                        backup_path.display()
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "could not verify backup target {}: {e}",
                        backup_path.display()
                    ));
                }
            }

            Ok(PlannedAction::TakeNewWithBackup {
                base_path: entry.base_path.clone(),
                artifact_path: entry.artifact_path.clone(),
                backup_path,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixtures::Fixture;
    use crate::testkit::{FakeRunner, TempDir};
    use std::os::unix::fs::symlink;

    fn write_etc(root: &SysRoot, rel: &str, bytes: &[u8]) {
        let p = root.path(format!("/etc/{rel}"));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, bytes).expect("write");
    }

    #[test]
    fn recognizes_all_six_suffixes_and_maps_base_paths() {
        let t = TempDir::new("conffiles_suffixes").expect("tmp");
        let root = SysRoot::at(t.path());

        let cases = [
            ("a.conf.dpkg-dist", "/etc/a.conf", ArtifactKind::DpkgDist),
            ("b.conf.dpkg-old", "/etc/b.conf", ArtifactKind::DpkgOld),
            ("c.conf.dpkg-new", "/etc/c.conf", ArtifactKind::DpkgNew),
            ("d.conf.ucf-dist", "/etc/d.conf", ArtifactKind::UcfDist),
            ("e.conf.ucf-old", "/etc/e.conf", ArtifactKind::UcfOld),
            ("f.conf.ucf-new", "/etc/f.conf", ArtifactKind::UcfNew),
        ];

        for (artifact, base, _) in cases {
            write_etc(&root, artifact, b"artifact\n");
            let base_rel = base.strip_prefix("/etc/").expect("prefix");
            write_etc(&root, base_rel, b"base\n");
        }
        // Regular non-artifact file must be ignored.
        write_etc(&root, "regular.conf", b"plain\n");

        let scanned = scan(&root);
        assert!(scanned.warnings.is_empty(), "{:?}", scanned.warnings);
        assert_eq!(scanned.entries.len(), 6);

        for (artifact, base, kind) in cases {
            let expected_artifact = PathBuf::from(format!("/etc/{artifact}"));
            let entry = scanned
                .entries
                .iter()
                .find(|e| e.artifact_path == expected_artifact)
                .expect("entry present");
            assert_eq!(entry.base_path, PathBuf::from(base));
            assert_eq!(entry.kind, kind);
            assert!(entry.base_exists);
            assert!(!entry.reason.is_empty());
        }
    }

    #[test]
    fn classifies_all_six_groups_in_priority_order() {
        let t = TempDir::new("conffiles_groups").expect("tmp");
        let root = SysRoot::at(t.path());

        write_etc(&root, "misc.conf.dpkg-dist", b"x\n");
        write_etc(&root, "xdg/user-dirs.conf.dpkg-dist", b"x\n");
        write_etc(&root, "apt/apt.conf.dpkg-dist", b"x\n");
        write_etc(&root, "hosts.dpkg-dist", b"x\n");
        write_etc(&root, "fstab.dpkg-dist", b"x\n");
        write_etc(&root, "ssh/sshd_config.dpkg-dist", b"x\n");

        let scanned = scan(&root);
        let grouped = scanned.grouped();
        let groups: Vec<ConffileGroup> = grouped.iter().map(|g| g.group).collect();
        assert_eq!(
            groups,
            vec![
                ConffileGroup::AuthAndAccess,
                ConffileGroup::Boot,
                ConffileGroup::Network,
                ConffileGroup::Services,
                ConffileGroup::Desktop,
                ConffileGroup::Other,
            ]
        );
    }

    #[test]
    fn strict_redaction_never_reads_or_leaks_sensitive_files() {
        const SENTINEL: &str = "SECRET_SENTINEL_DO_NOT_LEAK_948271";
        let t = TempDir::new("conffiles_redaction").expect("tmp");
        let root = SysRoot::at(t.path());

        let sensitive_artifacts = [
            "shadow.dpkg-dist",
            "pam.d/common-auth.dpkg-dist",
            "sudoers.dpkg-dist",
            "ssl/private/host.key.dpkg-dist",
        ];

        for rel in sensitive_artifacts {
            write_etc(&root, rel, format!("{SENTINEL}\n").as_bytes());
            let base = rel.strip_suffix(".dpkg-dist").expect("suffix");
            write_etc(&root, base, format!("{SENTINEL}_BASE\n").as_bytes());
        }

        let scanned = scan(&root);
        assert_eq!(scanned.entries.len(), sensitive_artifacts.len());

        for entry in &scanned.entries {
            assert!(
                entry.sensitive,
                "expected sensitive: {}",
                entry.artifact_path.display()
            );
            assert_eq!(entry.group, ConffileGroup::AuthAndAccess);
            assert_eq!(entry.recommendation, Recommendation::KeepMine);

            let preview = diff_preview(&root, entry);
            assert_eq!(preview, DiffPreview::Redacted);

            let rendered = format!("{scanned:?} {preview:?}");
            assert!(
                !rendered.contains(SENTINEL),
                "sentinel leaked for {}",
                entry.artifact_path.display()
            );
        }
    }

    #[test]
    fn symlink_loop_under_etc_does_not_hang_or_escape() {
        let t = TempDir::new("conffiles_symlink").expect("tmp");
        let root = SysRoot::at(t.path());

        write_etc(&root, "hosts.dpkg-dist", b"127.0.0.1 localhost\n");
        symlink(root.path("/etc"), root.path("/etc/loop")).expect("symlink");

        let scanned = scan(&root);
        assert_eq!(scanned.entries.len(), 1);
        assert_eq!(
            scanned.entries[0].artifact_path,
            PathBuf::from("/etc/hosts.dpkg-dist")
        );
    }

    #[test]
    fn diff_preview_handles_identical_diff_missing_binary_and_oversized() {
        let t = TempDir::new("conffiles_diff").expect("tmp");
        let root = SysRoot::at(t.path());

        // Identical
        write_etc(&root, "same.conf", b"line1\nline2\n");
        write_etc(&root, "same.conf.dpkg-dist", b"line1\nline2\n");

        // Differing
        write_etc(&root, "changed.conf", b"a\nold_line\nc\n");
        write_etc(&root, "changed.conf.dpkg-dist", b"a\nnew_line\nc\n");

        // Base missing
        write_etc(&root, "orphan.conf.dpkg-dist", b"only artifact\n");

        // Binary (contains NUL byte)
        write_etc(&root, "bin.conf", b"abc\0def");
        write_etc(&root, "bin.conf.dpkg-dist", b"abc\0ghi");

        // Oversized (> 256 KiB)
        let big = vec![b'x'; (MAX_DIFF_FILE_BYTES as usize) + 16];
        write_etc(&root, "big.conf", &big);
        write_etc(&root, "big.conf.dpkg-dist", b"small\n");

        let scanned = scan(&root);
        let find = |name: &str| {
            let want = format!("/etc/{name}");
            scanned
                .entries
                .iter()
                .find(|e| e.artifact_path == Path::new(&want))
                .expect("entry")
        };

        assert_eq!(
            diff_preview(&root, find("same.conf.dpkg-dist")),
            DiffPreview::Identical
        );
        assert_eq!(
            find("same.conf.dpkg-dist").recommendation,
            Recommendation::KeepMine
        );

        match diff_preview(&root, find("changed.conf.dpkg-dist")) {
            DiffPreview::Diff(text) => {
                assert!(text.contains("-old_line"), "{text}");
                assert!(text.contains("+new_line"), "{text}");
            }
            other => panic!("expected Diff, got {other:?}"),
        }

        assert_eq!(
            diff_preview(&root, find("orphan.conf.dpkg-dist")),
            DiffPreview::BaseMissing
        );
        assert_eq!(
            diff_preview(&root, find("bin.conf.dpkg-dist")),
            DiffPreview::Binary
        );
        assert_eq!(
            diff_preview(&root, find("big.conf.dpkg-dist")),
            DiffPreview::TooLarge
        );
    }

    #[test]
    fn scan_with_owners_queries_dpkg_and_tolerates_errors() {
        let t = TempDir::new("conffiles_owners").expect("tmp");
        let root = SysRoot::at(t.path());

        write_etc(&root, "apt/apt.conf", b"a\n");
        write_etc(&root, "apt/apt.conf.dpkg-dist", b"b\n");
        write_etc(&root, "local.conf", b"a\n");
        write_etc(&root, "local.conf.dpkg-old", b"b\n");

        let fake = FakeRunner::new().on(
            &[
                "dpkg-query",
                "-S",
                "--",
                "/etc/apt/apt.conf",
                "/etc/local.conf",
            ],
            Fixture {
                id: "dpkg_search".into(),
                stdout: b"apt: /etc/apt/apt.conf\n".to_vec(),
                stderr: b"dpkg-query: no path found matching pattern /etc/local.conf\n".to_vec(),
                code: 1,
            },
        );

        let scanned = scan_with_owners(&root, &fake);
        assert_eq!(fake.calls_to("dpkg-query").len(), 1);
        assert_eq!(
            fake.calls_to("dpkg-query")[0].argv,
            vec![
                DPKG_QUERY,
                "-S",
                "--",
                "/etc/apt/apt.conf",
                "/etc/local.conf",
            ]
        );

        let apt = scanned
            .entries
            .iter()
            .find(|e| e.base_path == Path::new("/etc/apt/apt.conf"))
            .expect("apt");
        assert_eq!(apt.owner.as_deref(), Some("apt"));

        let local = scanned
            .entries
            .iter()
            .find(|e| e.base_path == Path::new("/etc/local.conf"))
            .expect("local");
        assert_eq!(local.owner, None);

        // Tolerates missing dpkg-query cleanly.
        let missing = FakeRunner::new().not_installed("dpkg-query");
        let fallback = scan_with_owners(&root, &missing);
        assert_eq!(fallback.entries.len(), 2);
        assert!(fallback.entries.iter().all(|e| e.owner.is_none()));
        assert!(!fallback.warnings.is_empty());
    }

    #[test]
    fn plan_action_validates_choices_paths_and_existing_backups() {
        let t = TempDir::new("conffiles_plan").expect("tmp");
        let root = SysRoot::at(t.path());

        write_etc(&root, "hosts", b"127.0.0.1 localhost\n");
        write_etc(&root, "hosts.dpkg-dist", b"127.0.0.1 localhost new\n");
        write_etc(&root, "foo.conf.dpkg-old", b"old\n");
        write_etc(&root, "bar.conf.dpkg-new", b"new\n");

        let scanned = scan(&root);
        let dist = scanned
            .entries
            .iter()
            .find(|e| e.kind == ArtifactKind::DpkgDist)
            .expect("dist");
        let old = scanned
            .entries
            .iter()
            .find(|e| e.kind == ArtifactKind::DpkgOld)
            .expect("old");
        let new = scanned
            .entries
            .iter()
            .find(|e| e.kind == ArtifactKind::DpkgNew)
            .expect("new");

        // Valid KeepMine on .dpkg-dist
        assert_eq!(
            plan_action(&root, dist, Choice::KeepMine, "20260417").expect("keep mine"),
            PlannedAction::KeepMineRemoveArtifact {
                artifact_path: PathBuf::from("/etc/hosts.dpkg-dist"),
            }
        );

        // Valid TakeNew on .dpkg-dist
        let planned =
            plan_action(&root, dist, Choice::TakeNew, "20260417T120000Z").expect("take new");
        assert_eq!(
            planned,
            PlannedAction::TakeNewWithBackup {
                base_path: PathBuf::from("/etc/hosts"),
                artifact_path: PathBuf::from("/etc/hosts.dpkg-dist"),
                backup_path: PathBuf::from("/etc/hosts.debian-update-bak-20260417T120000Z"),
            }
        );

        // Refuse if backup target already exists
        write_etc(
            &root,
            "hosts.debian-update-bak-20260417T120000Z",
            b"existing\n",
        );
        assert!(plan_action(&root, dist, Choice::TakeNew, "20260417T120000Z").is_err());

        // Refuse bad stamp
        assert!(plan_action(&root, dist, Choice::TakeNew, "../bad").is_err());
        assert!(plan_action(&root, dist, Choice::TakeNew, "").is_err());

        // Refuse TakeNew on .dpkg-old and .dpkg-new
        assert!(plan_action(&root, old, Choice::TakeNew, "20260417").is_err());
        assert!(plan_action(&root, new, Choice::TakeNew, "20260417").is_err());

        // Valid RemoveOldBackup on .dpkg-old, refused on .dpkg-dist
        assert_eq!(
            plan_action(&root, old, Choice::RemoveOldBackup, "").expect("remove old"),
            PlannedAction::RemoveOldBackup {
                artifact_path: PathBuf::from("/etc/foo.conf.dpkg-old"),
            }
        );
        assert!(plan_action(&root, dist, Choice::RemoveOldBackup, "").is_err());

        // Refuse path traversal
        let mut forged = dist.clone();
        forged.base_path = PathBuf::from("/etc/../tmp/evil");
        forged.artifact_path = PathBuf::from("/etc/../tmp/evil.dpkg-dist");
        assert!(plan_action(&root, &forged, Choice::KeepMine, "20260417").is_err());

        // Refuse prefix trick (/etc2)
        forged.base_path = PathBuf::from("/etc2/hosts");
        forged.artifact_path = PathBuf::from("/etc2/hosts.dpkg-dist");
        assert!(plan_action(&root, &forged, Choice::KeepMine, "20260417").is_err());
    }
}
