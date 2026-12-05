//! Debian release feeds for held-back package judgement (D23, `docs/PROJECT_PLAN_2.0.md` §4.2):
//!
//! * [`TRANSITIONS_URL`]: ongoing Debian library/API transitions (`ben` export `packages.yaml`).
//! * [`EXCUSES_URL`]: Britney migration excuses (`excuses.yaml`, often 10+ MiB).
//!
//! Both feeds are fetched read-only over HTTPS via `curl` (`--proto =https`, time and size caps)
//! through [`CommandRunner`], cached atomically with mode `0600` for [`CACHE_TTL`] (6 hours), and
//! parsed with streaming line-based pure-Rust parsers (zero extra crates, bounded memory).
//!
//! Network failures, missing `curl`, timeouts, and HTML/non-YAML responses always return
//! [`FeedResult::Unavailable`] or `Err` — never silently "no transitions" or "no excuses".

use crate::listchanges::plain_text;
use crate::runner::{Cmd, CommandRunner};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Ongoing Debian transitions export (Ben `packages.yaml`).
pub const TRANSITIONS_URL: &str = "https://release.debian.org/transitions/export/packages.yaml";
/// Debian Britney migration excuses (`excuses.yaml`).
pub const EXCUSES_URL: &str = "https://release.debian.org/britney/excuses.yaml";
/// How long a cached feed file is reused before refreshing (6 hours, plan §4.2).
pub const CACHE_TTL: Duration = Duration::from_secs(6 * 3600);
/// `curl` on Debian.
pub const CURL: &str = "/usr/bin/curl";

/// Time limit for `curl`'s `--max-time` option (seconds).
pub const CURL_MAX_TIME_SECS: u64 = 20;
/// Runner timeout, slightly above [`CURL_MAX_TIME_SECS`] so `curl` reports its own error first.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(25);
/// Maximum accepted size of `transitions/export/packages.yaml` (8 MiB).
pub const MAX_TRANSITIONS_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum accepted size of `britney/excuses.yaml` (32 MiB).
pub const MAX_EXCUSES_BYTES: u64 = 32 * 1024 * 1024;

/// Cache file name for the transitions feed inside the caller-provided cache directory.
pub const TRANSITIONS_CACHE_FILE: &str = "transitions-packages.yaml";
/// Cache file name for the Britney excuses feed inside the caller-provided cache directory.
pub const EXCUSES_CACHE_FILE: &str = "britney-excuses.yaml";
/// File mode for cached feed files (owner read/write only).
pub const CACHE_FILE_MODE: u32 = 0o600;
/// Directory mode when creating a missing cache directory.
pub const CACHE_DIR_MODE: u32 = 0o700;

const MAX_NAME_CHARS: usize = 200;
const MAX_REASON_CHARS: usize = 300;
const MAX_REASONS: usize = 20;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One active Debian transition and the source packages it affects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionInfo {
    /// Transition identifier (for example `libbabl-0.2` or `auto-upperlimit-libfoo1`).
    pub name: String,
    /// Number of affected source packages (`packages.len()`).
    pub affected: usize,
    /// Affected source package names.
    pub packages: BTreeSet<String>,
}

/// Britney migration excuse summary for one source package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcuseInfo {
    /// Source package name.
    pub source: String,
    /// Age of the candidate upload in sid, in days (from `current-age` or `age`).
    pub age_days: Option<u32>,
    /// Candidate version in sid, when reported.
    pub new_version: Option<String>,
    /// True when Britney marks the item as blocked / not a migration candidate.
    pub policy_blocked: bool,
    /// Human-readable excuse lines from Britney (plain text, capped).
    pub reasons: Vec<String>,
}

/// Outcome of loading a cached remote feed.
///
/// Network errors, missing tools, and invalid responses are always [`FeedResult::Unavailable`],
/// distinct from an empty feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedResult<T> {
    /// Fetched fresh over HTTPS and parsed successfully.
    Fresh(T),
    /// Loaded from the local cache within [`CACHE_TTL`].
    Cached(T),
    /// Could not be fetched or parsed; carries the reason.
    Unavailable(String),
}

impl<T> FeedResult<T> {
    /// The parsed value when [`Fresh`](Self::Fresh) or [`Cached`](Self::Cached).
    pub fn value(&self) -> Option<&T> {
        match self {
            FeedResult::Fresh(v) | FeedResult::Cached(v) => Some(v),
            FeedResult::Unavailable(_) => None,
        }
    }

    /// Consumes `self`, returning the parsed value when available.
    pub fn into_value(self) -> Option<T> {
        match self {
            FeedResult::Fresh(v) | FeedResult::Cached(v) => Some(v),
            FeedResult::Unavailable(_) => None,
        }
    }

    /// True when the feed could not be fetched or parsed.
    pub fn is_unavailable(&self) -> bool {
        matches!(self, FeedResult::Unavailable(_))
    }

    /// The failure reason when [`Unavailable`](Self::Unavailable).
    pub fn error(&self) -> Option<&str> {
        match self {
            FeedResult::Unavailable(e) => Some(e),
            _ => None,
        }
    }
}

/// Builds the read-only HTTPS `curl` command for `url` with a byte cap of `max_bytes`.
pub fn fetch_cmd(url: &str, max_bytes: u64) -> Cmd {
    Cmd::parsed(CURL)
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--max-time",
            &CURL_MAX_TIME_SECS.to_string(),
            "--max-filesize",
            &max_bytes.to_string(),
            url,
        ])
        .timeout(FETCH_TIMEOUT)
}

/// Returns every transition in `transitions` that lists `source`, ordered by `affected` descending
/// (ties broken by transition `name` ascending).
pub fn find_for_source<'a>(
    transitions: &'a [TransitionInfo],
    source: &str,
) -> Vec<&'a TransitionInfo> {
    let mut hits: Vec<&TransitionInfo> = transitions
        .iter()
        .filter(|t| t.packages.contains(source))
        .collect();
    hits.sort_by(|a, b| {
        b.affected
            .cmp(&a.affected)
            .then_with(|| a.name.cmp(&b.name))
    });
    hits
}

/// Fetches (or serves from 6-hour cache) Debian's active transitions feed.
pub fn fetch_transitions(
    runner: &dyn CommandRunner,
    cache_dir: &Path,
) -> FeedResult<Vec<TransitionInfo>> {
    fetch_transitions_at(runner, cache_dir, SystemTime::now(), CACHE_TTL)
}

/// Like [`fetch_transitions`], with explicit clock and TTL (for deterministic tests).
pub fn fetch_transitions_at(
    runner: &dyn CommandRunner,
    cache_dir: &Path,
    now: SystemTime,
    ttl: Duration,
) -> FeedResult<Vec<TransitionInfo>> {
    fetch_cached(
        runner,
        TRANSITIONS_URL,
        MAX_TRANSITIONS_BYTES,
        cache_dir,
        TRANSITIONS_CACHE_FILE,
        now,
        ttl,
        parse_transitions_reader,
    )
}

/// Fetches (or serves from 6-hour cache) Debian's Britney excuses feed, keeping only entries for
/// `wanted_sources`.
pub fn fetch_excuses(
    runner: &dyn CommandRunner,
    cache_dir: &Path,
    wanted_sources: &BTreeSet<String>,
) -> FeedResult<BTreeMap<String, ExcuseInfo>> {
    fetch_excuses_at(
        runner,
        cache_dir,
        wanted_sources,
        SystemTime::now(),
        CACHE_TTL,
    )
}

/// Like [`fetch_excuses`], with explicit clock and TTL (for deterministic tests).
pub fn fetch_excuses_at(
    runner: &dyn CommandRunner,
    cache_dir: &Path,
    wanted_sources: &BTreeSet<String>,
    now: SystemTime,
    ttl: Duration,
) -> FeedResult<BTreeMap<String, ExcuseInfo>> {
    fetch_cached(
        runner,
        EXCUSES_URL,
        MAX_EXCUSES_BYTES,
        cache_dir,
        EXCUSES_CACHE_FILE,
        now,
        ttl,
        |reader| parse_excuses_reader(reader, wanted_sources),
    )
}

#[allow(clippy::too_many_arguments)]
fn fetch_cached<T, F>(
    runner: &dyn CommandRunner,
    url: &str,
    max_bytes: u64,
    cache_dir: &Path,
    cache_file: &str,
    now: SystemTime,
    ttl: Duration,
    parse: F,
) -> FeedResult<T>
where
    F: Fn(&mut dyn BufRead) -> Result<T, String>,
{
    if !url.starts_with("https://") {
        return FeedResult::Unavailable("refusing non-HTTPS feed URL".into());
    }
    let path = cache_dir.join(cache_file);
    if let Some(cached) = try_read_cache(&path, max_bytes, now, ttl, &parse) {
        return FeedResult::Cached(cached);
    }

    let out = match runner.run(&fetch_cmd(url, max_bytes)) {
        Ok(o) => o,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return FeedResult::Unavailable("curl is not installed".into());
        }
        Err(e) => return FeedResult::Unavailable(format!("curl could not run: {e}")),
    };
    if out.timed_out {
        return FeedResult::Unavailable(format!(
            "curl timed out after {} s",
            FETCH_TIMEOUT.as_secs()
        ));
    }
    if !out.success() {
        return FeedResult::Unavailable(crate::listchanges::failure_reason(
            "curl",
            out.code,
            &out.stderr_text(),
        ));
    }
    if out.stdout.len() as u64 > max_bytes {
        return FeedResult::Unavailable(format!("feed exceeded {max_bytes} byte limit"));
    }

    let mut cursor = io::Cursor::new(&out.stdout);
    let parsed = match parse(&mut cursor) {
        Ok(v) => v,
        Err(e) => return FeedResult::Unavailable(e),
    };
    // Best-effort cache write: if the cache folder is not writable, still return Fresh data.
    let _ = write_cache_atomic(cache_dir, &path, &out.stdout);
    FeedResult::Fresh(parsed)
}

fn try_read_cache<T, F>(
    path: &Path,
    max_bytes: u64,
    now: SystemTime,
    ttl: Duration,
    parse: &F,
) -> Option<T>
where
    F: Fn(&mut dyn BufRead) -> Result<T, String>,
{
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mtime = meta.modified().ok()?;
    let age = now.duration_since(mtime).ok()?;
    if age >= ttl {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file.take(max_bytes));
    parse(&mut reader).ok()
}

fn write_cache_atomic(dir: &Path, path: &Path, contents: &[u8]) -> io::Result<()> {
    ensure_cache_dir(dir)?;
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no cache file name"))?;
    let (tmp_path, mut file) = create_temp_0600(dir, base)?;
    let result = (|| {
        file.set_permissions(std::fs::Permissions::from_mode(CACHE_FILE_MODE))?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

fn ensure_cache_dir(dir: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a symbolic link", dir.display()),
        )),
        Ok(m) if !m.is_dir() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a folder", dir.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(CACHE_DIR_MODE)
                .create(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(CACHE_DIR_MODE))
        }
        Err(e) => Err(e),
    }
}

fn create_temp_0600(dir: &Path, base: &str) -> io::Result<(PathBuf, File)> {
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
            .mode(CACHE_FILE_MODE)
            .open(&p)
        {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary name",
    ))
}

// ---------------------------------------------------------------------------
// Streaming YAML parser: transitions/export/packages.yaml
// ---------------------------------------------------------------------------

/// Parses Debian's `transitions/export/packages.yaml` into [`TransitionInfo`] entries sorted by
/// transition name.
///
/// Accepts both Ben's package-centric sequence export (`- name: <pkg>` with `list:` of
/// `[transition, status]` pairs or `transition: status` mappings) and transition-centric YAML
/// mappings/sequences (`transition: [pkg, ...]` or `- name: <transition>` with `packages:`).
/// Rejects empty, HTML, and non-YAML responses as `Err`.
pub fn parse_transitions(text: &str) -> Result<Vec<TransitionInfo>, String> {
    let mut cursor = io::Cursor::new(text.as_bytes());
    parse_transitions_reader(&mut cursor)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransMode {
    Start,
    EmptyDone,
    Sequence,
    Mapping,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeqField {
    None,
    Packages,
    List,
}

#[derive(Default)]
struct SeqItem {
    name: Option<String>,
    plain_items: Vec<String>,
    pair_items: Vec<(String, String)>,
    has_packages_key: bool,
    has_list_key: bool,
    pending_pair: Option<(String, usize)>,
}

/// Streaming version of [`parse_transitions`] that reads line-by-line from `reader`.
pub fn parse_transitions_reader(reader: &mut dyn BufRead) -> Result<Vec<TransitionInfo>, String> {
    let mut mode = TransMode::Start;
    let mut by_transition: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    // Sequence-mode state
    let mut seq_item: Option<SeqItem> = None;
    let mut seq_field = SeqField::None;
    let mut seq_key_indent: usize = 2;

    // Mapping-mode state
    let mut map_key: Option<String> = None;
    let mut map_saw_list = false;
    let mut map_nested_list = false;
    let mut map_inactive = false;
    let mut map_pending_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut valid_entries: usize = 0;

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed to read transitions feed: {e}"))?;
        if n == 0 {
            break;
        }
        let raw = line.trim_end_matches(['\r', '\n']);
        let indent = leading_spaces(raw);
        let trimmed = raw[indent..].trim_end();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" && mode == TransMode::Start {
            continue;
        }
        if trimmed == "..." {
            break;
        }
        if looks_like_html(trimmed) {
            return Err("transitions feed looks like HTML, not YAML".into());
        }

        if mode == TransMode::Start {
            if trimmed == "[]" {
                mode = TransMode::EmptyDone;
                continue;
            }
            if indent == 0 && (trimmed == "-" || trimmed.starts_with("- ")) {
                mode = TransMode::Sequence;
            } else if indent == 0 && !trimmed.starts_with('{') && !trimmed.starts_with('[') {
                if split_yaml_kv(trimmed).is_some() {
                    mode = TransMode::Mapping;
                } else {
                    return Err("transitions feed is not valid YAML".into());
                }
            } else {
                return Err("transitions feed is not valid YAML".into());
            }
        }

        match mode {
            TransMode::Start => {}
            TransMode::EmptyDone => {
                return Err("unexpected trailing content after empty transitions list".into());
            }
            TransMode::Sequence => {
                if indent == 0 {
                    if let Some(prev) = seq_item.take() {
                        flush_seq_item(prev, &mut by_transition)?;
                        valid_entries += 1;
                    }
                    let rest = if trimmed == "-" {
                        ""
                    } else if let Some(r) = trimmed.strip_prefix("- ") {
                        r
                    } else {
                        return Err("malformed top-level item in transitions feed".into());
                    };
                    let mut item = SeqItem::default();
                    seq_field = SeqField::None;
                    seq_key_indent = 2;
                    let rest_trim = rest.trim_start();
                    if !rest_trim.is_empty() {
                        seq_key_indent = 2 + (rest.len() - rest_trim.len());
                        seq_field = apply_seq_kv(&mut item, rest_trim)?;
                    }
                    seq_item = Some(item);
                } else {
                    let Some(item) = seq_item.as_mut() else {
                        return Err("unexpected indented line in transitions feed".into());
                    };
                    if indent <= seq_key_indent && !trimmed.starts_with('-') {
                        seq_key_indent = indent;
                        seq_field = apply_seq_kv(item, trimmed)?;
                    } else {
                        apply_seq_nested(item, seq_field, indent, trimmed)?;
                    }
                }
            }
            TransMode::Mapping => {
                if indent == 0 {
                    if let Some(prev) = map_key.take() {
                        if !map_saw_list {
                            return Err(format!(
                                "transitions entry {prev:?} has no package list (not transitions YAML)"
                            ));
                        }
                        if !map_inactive {
                            by_transition
                                .entry(prev)
                                .or_default()
                                .extend(std::mem::take(&mut map_pending_pkgs));
                        } else {
                            map_pending_pkgs.clear();
                        }
                        valid_entries += 1;
                    }
                    let Some((k, v)) = split_yaml_kv(trimmed) else {
                        return Err("malformed top-level mapping in transitions feed".into());
                    };
                    let key = sanitize_name(&unquote_yaml(k));
                    if key.is_empty() {
                        return Err("empty transition name in transitions feed".into());
                    }
                    map_key = Some(key);
                    map_saw_list = false;
                    map_nested_list = false;
                    map_inactive = false;
                    map_pending_pkgs.clear();
                    if !v.is_empty() {
                        let list = parse_inline_list(v).ok_or_else(|| {
                            "transitions entry value is not a package list (not transitions YAML)"
                                .to_owned()
                        })?;
                        for pkg in list {
                            let pkg = sanitize_name(&pkg);
                            if !pkg.is_empty() {
                                map_pending_pkgs.insert(pkg);
                            }
                        }
                        map_saw_list = true;
                    }
                } else if let Some(rest) = trimmed.strip_prefix("- ") {
                    let pkg = sanitize_name(&unquote_yaml(rest));
                    if !pkg.is_empty() {
                        map_pending_pkgs.insert(pkg);
                    }
                    map_saw_list = true;
                } else if let Some((k, v)) = split_yaml_kv(trimmed) {
                    let key = unquote_yaml(k);
                    if key == "packages" || key == "list" {
                        if !v.is_empty() {
                            let list = parse_inline_list(v).ok_or_else(|| {
                                "malformed inline package list in transitions feed".to_owned()
                            })?;
                            for pkg in list {
                                let pkg = sanitize_name(&pkg);
                                if !pkg.is_empty() {
                                    map_pending_pkgs.insert(pkg);
                                }
                            }
                            map_saw_list = true;
                            map_nested_list = false;
                        } else {
                            map_nested_list = true;
                            map_saw_list = true;
                        }
                    } else if key == "status" {
                        map_nested_list = false;
                        if is_inactive_status(&unquote_yaml(v)) {
                            map_inactive = true;
                        }
                    } else {
                        map_nested_list = false;
                    }
                } else if !map_nested_list {
                    return Err("unreadable line in transitions feed".into());
                }
            }
        }
    }

    match mode {
        TransMode::Start => return Err("empty transitions feed".into()),
        TransMode::EmptyDone => return Ok(Vec::new()),
        TransMode::Sequence => {
            if let Some(prev) = seq_item.take() {
                flush_seq_item(prev, &mut by_transition)?;
                valid_entries += 1;
            }
        }
        TransMode::Mapping => {
            if let Some(prev) = map_key.take() {
                if !map_saw_list {
                    return Err(format!(
                        "transitions entry {prev:?} has no package list (not transitions YAML)"
                    ));
                }
                if !map_inactive {
                    by_transition
                        .entry(prev)
                        .or_default()
                        .extend(map_pending_pkgs);
                }
                valid_entries += 1;
            }
        }
    }

    if valid_entries == 0 {
        return Err("transitions feed contained no entries".into());
    }

    Ok(by_transition
        .into_iter()
        .map(|(name, packages)| TransitionInfo {
            affected: packages.len(),
            name,
            packages,
        })
        .collect())
}

fn apply_seq_kv(item: &mut SeqItem, line: &str) -> Result<SeqField, String> {
    let Some((k, v)) = split_yaml_kv(line) else {
        return Err("malformed entry in transitions feed".into());
    };
    let key = unquote_yaml(k);
    match key.as_str() {
        "name" => {
            let name = sanitize_name(&unquote_yaml(v));
            if !name.is_empty() {
                item.name = Some(name);
            }
            Ok(SeqField::None)
        }
        "packages" => {
            item.has_packages_key = true;
            if !v.is_empty() {
                let list = parse_inline_list(v)
                    .ok_or_else(|| "malformed packages list in transitions feed".to_owned())?;
                item.plain_items
                    .extend(list.into_iter().map(|p| sanitize_name(&p)));
                Ok(SeqField::None)
            } else {
                Ok(SeqField::Packages)
            }
        }
        "list" => {
            item.has_list_key = true;
            if !v.is_empty() {
                let list = parse_inline_list(v)
                    .ok_or_else(|| "malformed list field in transitions feed".to_owned())?;
                item.plain_items
                    .extend(list.into_iter().map(|p| sanitize_name(&p)));
                Ok(SeqField::None)
            } else {
                Ok(SeqField::List)
            }
        }
        _ => Ok(SeqField::None),
    }
}

fn apply_seq_nested(
    item: &mut SeqItem,
    field: SeqField,
    indent: usize,
    trimmed: &str,
) -> Result<(), String> {
    match field {
        SeqField::None => Ok(()),
        SeqField::Packages => {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let pkg = sanitize_name(&unquote_yaml(rest));
                if !pkg.is_empty() {
                    item.plain_items.push(pkg);
                }
            }
            Ok(())
        }
        SeqField::List => {
            if let Some(rest) = trimmed.strip_prefix("- - ") {
                // First element of a 2-tuple in Ben's `packages.yaml`:
                //   - - auto-libfoo1
                //     - ongoing
                if let Some((prev, _)) = item.pending_pair.take() {
                    item.pair_items.push((prev, String::new()));
                }
                let trans = sanitize_name(&unquote_yaml(rest));
                if !trans.is_empty() {
                    item.pending_pair = Some((trans, indent));
                }
            } else if let Some(rest) = trimmed.strip_prefix("- ") {
                if let Some(inline) = parse_inline_list(rest) {
                    if let Some((prev, _)) = item.pending_pair.take() {
                        item.pair_items.push((prev, String::new()));
                    }
                    if let Some(first) = inline.first() {
                        let trans = sanitize_name(first);
                        let status = inline.get(1).cloned().unwrap_or_default();
                        if !trans.is_empty() {
                            item.pair_items.push((trans, status));
                        }
                    }
                } else if let Some((prev, pair_indent)) = item.pending_pair.take() {
                    if indent > pair_indent {
                        item.pair_items.push((prev, unquote_yaml(rest)));
                    } else {
                        item.pair_items.push((prev, String::new()));
                        let val = sanitize_name(&unquote_yaml(rest));
                        if !val.is_empty() {
                            item.plain_items.push(val);
                        }
                    }
                } else {
                    let val = sanitize_name(&unquote_yaml(rest));
                    if !val.is_empty() {
                        item.plain_items.push(val);
                    }
                }
            } else if let Some((k, v)) = split_yaml_kv(trimmed) {
                // Mapping form under `list:` (`transition: status`).
                if let Some((prev, _)) = item.pending_pair.take() {
                    item.pair_items.push((prev, String::new()));
                }
                let trans = sanitize_name(&unquote_yaml(k));
                if !trans.is_empty() {
                    item.pair_items.push((trans, unquote_yaml(v)));
                }
            }
            Ok(())
        }
    }
}

fn flush_seq_item(
    mut item: SeqItem,
    by_transition: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<(), String> {
    if let Some((prev, _)) = item.pending_pair.take() {
        item.pair_items.push((prev, String::new()));
    }
    let Some(name) = item.name else {
        return Err("transitions entry is missing 'name'".into());
    };
    if !item.has_packages_key && !item.has_list_key {
        return Err(format!(
            "transitions entry {name:?} has neither 'list' nor 'packages'"
        ));
    }
    if !item.pair_items.is_empty() {
        // Package-centric Ben export: `name` is the source package, `pair_items` are transitions.
        for (transition, status) in item.pair_items {
            if !is_inactive_status(&status) && !transition.is_empty() {
                by_transition
                    .entry(transition)
                    .or_default()
                    .insert(name.clone());
            }
        }
    } else {
        // Transition-centric export: `name` is the transition, `plain_items` are source packages.
        let set = by_transition.entry(name).or_default();
        for pkg in item.plain_items {
            if !pkg.is_empty() {
                set.insert(pkg);
            }
        }
    }
    Ok(())
}

fn is_inactive_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "finished" | "done" | "ignored" | "removed"
    )
}

// ---------------------------------------------------------------------------
// Streaming YAML parser: britney/excuses.yaml
// ---------------------------------------------------------------------------

/// Streams Debian's `britney/excuses.yaml`, retaining only entries whose source package is in
/// `wanted_sources`.
///
/// Always validates the document structure even when `wanted_sources` is empty, rejecting empty,
/// HTML, and non-YAML responses as `Err`.
pub fn parse_excuses(
    text: &str,
    wanted_sources: &BTreeSet<String>,
) -> Result<BTreeMap<String, ExcuseInfo>, String> {
    let mut cursor = io::Cursor::new(text.as_bytes());
    parse_excuses_reader(&mut cursor, wanted_sources)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExcuseSection {
    Top,
    Excuses,
    PolicyInfo,
    PolicyAge,
    PolicyOther,
}

#[derive(Default)]
struct ExcuseDraft {
    source: Option<String>,
    item_name: Option<String>,
    age_days: Option<u32>,
    new_version: Option<String>,
    policy_blocked: bool,
    reasons: Vec<String>,
}

/// Streaming version of [`parse_excuses`] that reads line-by-line from `reader`.
pub fn parse_excuses_reader(
    reader: &mut dyn BufRead,
    wanted_sources: &BTreeSet<String>,
) -> Result<BTreeMap<String, ExcuseInfo>, String> {
    let mut saw_sources = false;
    let mut in_sources = false;
    let mut empty_sources = false;
    let mut item_indent: Option<usize> = None;
    let mut key_indent: usize = 2;
    let mut excuse_item_indent: Option<usize> = None;
    let mut section = ExcuseSection::Top;
    let mut draft: Option<ExcuseDraft> = None;
    let mut out: BTreeMap<String, ExcuseInfo> = BTreeMap::new();
    let mut primary_seen: BTreeSet<String> = BTreeSet::new();

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed to read excuses feed: {e}"))?;
        if n == 0 {
            break;
        }
        let raw = line.trim_end_matches(['\r', '\n']);
        let indent = leading_spaces(raw);
        let trimmed = raw[indent..].trim_end();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" && !saw_sources {
            continue;
        }
        if trimmed == "..." {
            break;
        }
        if looks_like_html(trimmed) {
            return Err("excuses feed looks like HTML, not YAML".into());
        }

        if !in_sources {
            if indent == 0 {
                let Some((k, v)) = split_yaml_kv(trimmed) else {
                    return Err("excuses feed is not valid YAML".into());
                };
                if unquote_yaml(k) == "sources" {
                    saw_sources = true;
                    if v == "[]" {
                        empty_sources = true;
                    } else if v.is_empty() {
                        in_sources = true;
                    } else {
                        return Err("invalid 'sources:' value in excuses feed".into());
                    }
                }
            }
            continue;
        }

        // Inside `sources:`
        if indent == 0 && !trimmed.starts_with('-') {
            if split_yaml_kv(trimmed).is_some() {
                // Another top-level key after `sources:`.
                if let Some(prev) = draft.take() {
                    flush_excuse_draft(prev, wanted_sources, &mut out, &mut primary_seen);
                }
                in_sources = false;
                continue;
            }
            return Err("malformed line inside excuses 'sources:' section".into());
        }

        let is_new_item = match item_indent {
            None => {
                if trimmed == "-" || trimmed.starts_with("- ") {
                    item_indent = Some(indent);
                    true
                } else {
                    return Err("expected list item under 'sources:' in excuses feed".into());
                }
            }
            Some(ii) => indent == ii && (trimmed == "-" || trimmed.starts_with("- ")),
        };

        if is_new_item {
            if let Some(prev) = draft.take() {
                flush_excuse_draft(prev, wanted_sources, &mut out, &mut primary_seen);
            }
            let ii = item_indent.unwrap_or(0);
            let mut next = ExcuseDraft::default();
            section = ExcuseSection::Top;
            excuse_item_indent = None;
            key_indent = ii + 2;
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let rest_trim = rest.trim_start();
                if !rest_trim.is_empty() {
                    key_indent = ii + 2 + (rest.len() - rest_trim.len());
                    section = apply_excuse_top_kv(&mut next, rest_trim);
                }
            }
            draft = Some(next);
            continue;
        }

        let Some(cur) = draft.as_mut() else {
            return Err("unexpected line before first excuses entry".into());
        };

        // Handle excuse list items & wrapped continuation lines first.
        if section == ExcuseSection::Excuses {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                if indent >= key_indent {
                    excuse_item_indent = Some(indent);
                    let text = plain_text(&unquote_yaml(rest), MAX_REASON_CHARS);
                    if text.contains("BLOCKED:") || text.contains("Issues preventing migration") {
                        cur.policy_blocked = true;
                    }
                    if !text.is_empty() && cur.reasons.len() < MAX_REASONS {
                        cur.reasons.push(text);
                    }
                    continue;
                }
            } else if excuse_item_indent.is_some_and(|ei| indent > ei) {
                // Wrapped multiline continuation of the last excuse line.
                let cont = plain_text(trimmed, MAX_REASON_CHARS);
                if cont.contains("BLOCKED:") {
                    cur.policy_blocked = true;
                }
                if let Some(last) = cur.reasons.last_mut()
                    && !cont.is_empty()
                {
                    let combined = format!("{last} {cont}");
                    *last = plain_text(&combined, MAX_REASON_CHARS);
                }
                continue;
            }
        }

        if indent <= key_indent && !trimmed.starts_with('-') {
            key_indent = indent;
            excuse_item_indent = None;
            section = apply_excuse_top_kv(cur, trimmed);
            continue;
        }

        match section {
            ExcuseSection::Top | ExcuseSection::Excuses => {}
            ExcuseSection::PolicyInfo => {
                if indent == key_indent + 2
                    && let Some((k, _)) = split_yaml_kv(trimmed)
                {
                    section = if unquote_yaml(k) == "age" {
                        ExcuseSection::PolicyAge
                    } else {
                        ExcuseSection::PolicyOther
                    };
                }
            }
            ExcuseSection::PolicyAge | ExcuseSection::PolicyOther => {
                if indent == key_indent + 2 {
                    if let Some((k, _)) = split_yaml_kv(trimmed) {
                        section = if unquote_yaml(k) == "age" {
                            ExcuseSection::PolicyAge
                        } else {
                            ExcuseSection::PolicyOther
                        };
                    }
                } else if indent >= key_indent + 4
                    && let Some((k, v)) = split_yaml_kv(trimmed)
                {
                    let key = unquote_yaml(k);
                    let val = unquote_yaml(v);
                    if section == ExcuseSection::PolicyAge && key == "current-age" {
                        if let Ok(days) = val.parse::<u32>() {
                            cur.age_days = Some(days);
                        }
                    } else if key == "verdict" && val.starts_with("REJECTED") {
                        cur.policy_blocked = true;
                    }
                }
            }
        }
    }

    if let Some(prev) = draft.take() {
        flush_excuse_draft(prev, wanted_sources, &mut out, &mut primary_seen);
    }

    if !saw_sources {
        return Err("excuses feed is empty or missing 'sources:' section".into());
    }
    if !empty_sources && item_indent.is_none() && out.is_empty() {
        // `sources:` with no entries at all is still valid empty only if nothing invalid followed.
        return Ok(out);
    }
    Ok(out)
}

fn apply_excuse_top_kv(draft: &mut ExcuseDraft, line: &str) -> ExcuseSection {
    let Some((k, v)) = split_yaml_kv(line) else {
        return ExcuseSection::Top;
    };
    let key = unquote_yaml(k);
    match key.as_str() {
        "source" => {
            draft.source = non_null_scalar(v).map(|s| sanitize_name(&s));
            ExcuseSection::Top
        }
        "item-name" | "item" => {
            draft.item_name = non_null_scalar(v).map(|s| sanitize_name(&s));
            ExcuseSection::Top
        }
        "new-version" => {
            draft.new_version = non_null_scalar(v).map(|s| plain_text(&s, MAX_NAME_CHARS));
            ExcuseSection::Top
        }
        "age" => {
            if let Ok(days) = unquote_yaml(v).parse::<u32>() {
                draft.age_days = Some(days);
            }
            ExcuseSection::Top
        }
        "is-candidate" | "can-update" => {
            if unquote_yaml(v).eq_ignore_ascii_case("false") {
                draft.policy_blocked = true;
            }
            ExcuseSection::Top
        }
        "excuses" => {
            if v == "[]" {
                ExcuseSection::Top
            } else {
                ExcuseSection::Excuses
            }
        }
        "policy_info" => ExcuseSection::PolicyInfo,
        _ => ExcuseSection::Top,
    }
}

fn flush_excuse_draft(
    draft: ExcuseDraft,
    wanted_sources: &BTreeSet<String>,
    out: &mut BTreeMap<String, ExcuseInfo>,
    primary_seen: &mut BTreeSet<String>,
) {
    let source = match draft.source.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => s.to_owned(),
        None => match draft.item_name.as_deref() {
            Some(item) => normalize_item_source(item),
            None => return,
        },
    };
    if source.is_empty() || !wanted_sources.contains(&source) {
        return;
    }
    let is_primary = draft
        .item_name
        .as_deref()
        .is_none_or(|item| item == source && !item.starts_with('-') && !item.contains('/'));
    if !is_primary && primary_seen.contains(&source) {
        return;
    }
    if is_primary {
        primary_seen.insert(source.clone());
    }
    out.insert(
        source.clone(),
        ExcuseInfo {
            source,
            age_days: draft.age_days,
            new_version: draft.new_version,
            policy_blocked: draft.policy_blocked,
            reasons: draft.reasons,
        },
    );
}

fn normalize_item_source(item: &str) -> String {
    let stripped = item.strip_prefix('-').unwrap_or(item);
    let base = stripped.split('/').next().unwrap_or(stripped);
    let base = base.split_whitespace().next().unwrap_or(base);
    sanitize_name(base)
}

// ---------------------------------------------------------------------------
// Small YAML line helpers (no external crates)
// ---------------------------------------------------------------------------

fn leading_spaces(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b' ').count()
}

fn looks_like_html(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("<!doctype")
        || lower.starts_with("<html")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
        || lower.starts_with("<title")
        || lower.starts_with("<?xml")
        || (trimmed.starts_with('<') && trimmed.contains('>'))
}

/// Splits a YAML `key: value` line on the first colon followed by end-of-line or whitespace,
/// ignoring colons inside single or double quotes.
fn split_yaml_kv(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let next = bytes.get(i + 1).copied();
                if next.is_none() || next.is_some_and(|c| c == b' ' || c == b'\t') {
                    let key = line[..i].trim();
                    let val = strip_unquoted_comment(line[i + 1..].trim());
                    return (!key.is_empty()).then_some((key, val));
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_unquoted_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') =>
            {
                return s[..i].trim_end();
            }
            _ => {}
        }
    }
    s.trim_end()
}

fn unquote_yaml(s: &str) -> String {
    let s = strip_unquoted_comment(s.trim());
    if let Some(inner) = s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return inner.replace("''", "'");
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push(' '),
                    Some('t') => out.push(' '),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => out.push(other),
                    None => break,
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    s.to_owned()
}

fn non_null_scalar(raw: &str) -> Option<String> {
    let trimmed = strip_unquoted_comment(raw.trim());
    if trimmed.is_empty() || matches!(trimmed, "null" | "~" | "None" | "'-'" | "\"-\"" | "-") {
        return None;
    }
    let val = unquote_yaml(trimmed);
    (!val.is_empty() && val != "-").then_some(val)
}

fn parse_inline_list(raw: &str) -> Option<Vec<String>> {
    let inner = strip_unquoted_comment(raw.trim())
        .strip_prefix('[')?
        .strip_suffix(']')?
        .trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, b) in inner.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b',' if !in_single && !in_double => {
                let v = unquote_yaml(&inner[start..i]);
                if !v.is_empty() {
                    items.push(v);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = unquote_yaml(&inner[start..]);
    if !last.is_empty() {
        items.push(last);
    }
    Some(items)
}

fn sanitize_name(s: &str) -> String {
    plain_text(s.trim(), MAX_NAME_CHARS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::fixtures::Fixture;
    use crate::testkit::{FakeRunner, TempDir};

    const SAMPLE_BEN_TRANSITIONS: &str = "\
- list:
  - - libbabl-0.2
    - ongoing
  - - python3.14
    - ongoing
  name: gimp
- list:
  - - libbabl-0.2
    - ongoing
  name: gegl
- list:
  - - old-finished
    - finished
  name: foo
";

    const SAMPLE_MAPPING_TRANSITIONS: &str = "\
---
# Debian active transitions
libbabl-0.2:
  - gimp
  - gegl
  - darktable
openssl3: [curl, wget]
";

    const SAMPLE_EXCUSES: &str = "\
generated-date: 2026-11-21 12:00:00+00:00
sources:
- component: main
  excuses:
  - Migration status for gimp (3.0.0-1 to 3.0.2-1): BLOCKED: Rejected/violates migration
    policy/introduces a regression
  - Issues preventing migration:
  - Too young, only 2 of 5 days old
  - Depends: gimp babl (not considered)
  is-candidate: false
  item-name: gimp
  new-version: 3.0.2-1
  old-version: 3.0.0-1
  policy_info:
    age:
      age-requirement: 5
      current-age: 2
      verdict: REJECTED_TEMPORARILY
    rc-bugs:
      verdict: PASS
  source: gimp
- component: main
  excuses:
  - Migration status for bash (5.3-4 to 5.3-4+b1): Will attempt migration
  is-candidate: true
  item-name: bash
  new-version: '5.3-4+b1'
  policy_info:
    age:
      age-requirement: 5
      current-age: 7
      verdict: PASS
  source: bash
- component: main
  excuses:
  - Ignoring binNMU entry when primary exists
  item-name: gimp/amd64
  new-version: 3.0.2-1+b1
  policy_info:
    age:
      current-age: 99
  source: gimp
";

    fn fixture_ok(body: &str) -> Fixture {
        Fixture {
            id: "test".into(),
            stdout: body.as_bytes().to_vec(),
            stderr: Vec::new(),
            code: 0,
        }
    }

    fn fixture_err(code: i32, stderr: &str) -> Fixture {
        Fixture {
            id: "test-err".into(),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).expect("meta").permissions().mode() & 0o7777
    }

    #[test]
    fn parses_ben_package_centric_transitions_yaml() {
        let parsed = parse_transitions(SAMPLE_BEN_TRANSITIONS).expect("ben yaml");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "libbabl-0.2");
        assert_eq!(parsed[0].affected, 2);
        assert_eq!(
            parsed[0].packages,
            BTreeSet::from(["gegl".into(), "gimp".into()])
        );
        assert_eq!(parsed[1].name, "python3.14");
        assert_eq!(parsed[1].affected, 1);
        assert_eq!(parsed[1].packages, BTreeSet::from(["gimp".into()]));

        // `find_for_source` orders largest transition first.
        let hits = find_for_source(&parsed, "gimp");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].name, "libbabl-0.2");
        assert_eq!(hits[1].name, "python3.14");
    }

    #[test]
    fn parses_mapping_and_transition_sequence_formats() {
        let parsed = parse_transitions(SAMPLE_MAPPING_TRANSITIONS).expect("mapping yaml");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "libbabl-0.2");
        assert_eq!(parsed[0].affected, 3);
        assert_eq!(parsed[1].name, "openssl3");
        assert_eq!(
            parsed[1].packages,
            BTreeSet::from(["curl".into(), "wget".into()])
        );

        let seq = "\
- name: libbabl-0.2
  packages:
    - gimp
    - gegl
";
        let parsed_seq = parse_transitions(seq).expect("seq yaml");
        assert_eq!(parsed_seq.len(), 1);
        assert_eq!(parsed_seq[0].name, "libbabl-0.2");
        assert_eq!(parsed_seq[0].affected, 2);

        // Mapping under `list:` form as well.
        let list_map = "\
- name: bctoolbox
  list:
    auto-upperlimit-libbctoolbox1: ongoing
";
        let parsed_lm = parse_transitions(list_map).expect("list map");
        assert_eq!(parsed_lm.len(), 1);
        assert_eq!(parsed_lm[0].name, "auto-upperlimit-libbctoolbox1");
        assert!(parsed_lm[0].packages.contains("bctoolbox"));
    }

    #[test]
    fn transitions_rejects_empty_html_and_garbage() {
        for bad in [
            "",
            "   \n# comment only\n",
            "<!DOCTYPE html><html><body>502 Bad Gateway</body></html>",
            "<html><head><title>404</title></head></html>",
            "404 Not Found",
            "Content-Type: text/html\nServer: nginx\n",
            "{\"error\": \"rate limited\"}",
            "- name: missing-list\n",
        ] {
            assert!(parse_transitions(bad).is_err(), "must reject: {bad:?}");
        }
        assert_eq!(parse_transitions("[]\n"), Ok(Vec::new()));
    }

    #[test]
    fn parses_excuses_filtering_to_wanted_sources() {
        let wanted = BTreeSet::from(["gimp".into(), "not-present".into()]);
        let map = parse_excuses(SAMPLE_EXCUSES, &wanted).expect("excuses");
        assert_eq!(map.len(), 1);
        let gimp = map.get("gimp").expect("gimp");
        assert_eq!(gimp.source, "gimp");
        assert_eq!(gimp.age_days, Some(2));
        assert_eq!(gimp.new_version.as_deref(), Some("3.0.2-1"));
        assert!(gimp.policy_blocked);
        assert!(
            gimp.reasons[0].contains("policy/introduces a regression"),
            "multiline excuse joined: {:?}",
            gimp.reasons
        );
        assert!(
            gimp.reasons
                .iter()
                .any(|r| r == "Too young, only 2 of 5 days old")
        );

        let wanted_bash = BTreeSet::from(["bash".into()]);
        let map_bash = parse_excuses(SAMPLE_EXCUSES, &wanted_bash).expect("bash");
        let bash = map_bash.get("bash").expect("bash");
        assert_eq!(bash.age_days, Some(7));
        assert_eq!(bash.new_version.as_deref(), Some("5.3-4+b1"));
        assert!(!bash.policy_blocked);
    }

    #[test]
    fn excuses_rejects_empty_html_and_garbage() {
        let wanted = BTreeSet::from(["bash".into()]);
        for bad in [
            "",
            "  \n# nothing\n",
            "<!DOCTYPE html><html><body>503</body></html>",
            "<html><body>Error</body></html>",
            "plain garbage without yaml",
            "generated-date: 2026-11-21\n",
            "sources:\n  not-a-list-item\n",
        ] {
            assert!(parse_excuses(bad, &wanted).is_err(), "must reject: {bad:?}");
        }
        assert_eq!(parse_excuses("sources: []\n", &wanted), Ok(BTreeMap::new()));
    }

    #[test]
    fn cache_ttl_fresh_cached_stale_and_0600_mode() {
        let tmp = TempDir::new("transitions-cache").expect("tmp");
        let cmd = fetch_cmd(TRANSITIONS_URL, MAX_TRANSITIONS_BYTES);
        let argv_owned = cmd.argv();
        let argv: Vec<&str> = argv_owned.iter().map(String::as_str).collect();

        assert_eq!(
            argv,
            [
                CURL,
                "-fsSL",
                "--proto",
                "=https",
                "--max-time",
                "20",
                "--max-filesize",
                &MAX_TRANSITIONS_BYTES.to_string(),
                TRANSITIONS_URL,
            ]
        );

        let fake = FakeRunner::new().on(&argv, fixture_ok(SAMPLE_BEN_TRANSITIONS));
        let t0 = SystemTime::now();

        // 1. Cold cache -> Fresh, writes atomic 0600 file.
        let r1 = fetch_transitions_at(&fake, tmp.path(), t0, CACHE_TTL);
        assert!(matches!(r1, FeedResult::Fresh(ref v) if v.len() == 2));
        assert_eq!(fake.calls_to("curl").len(), 1);
        let cache_file = tmp.path().join(TRANSITIONS_CACHE_FILE);
        assert_eq!(mode(&cache_file), 0o600);

        // 2. Within 6h (e.g. +5h) -> Cached, zero extra curl calls.
        let t_within = t0 + Duration::from_secs(5 * 3600);
        let r2 = fetch_transitions_at(&fake, tmp.path(), t_within, CACHE_TTL);
        assert!(matches!(r2, FeedResult::Cached(ref v) if v.len() == 2));
        assert_eq!(fake.calls_to("curl").len(), 1);

        // 3. Past 6h (+7h) -> stale, refreshes over HTTPS -> Fresh.
        let t_stale = t0 + Duration::from_secs(7 * 3600);
        let r3 = fetch_transitions_at(&fake, tmp.path(), t_stale, CACHE_TTL);
        assert!(matches!(r3, FeedResult::Fresh(ref v) if v.len() == 2));
        assert_eq!(fake.calls_to("curl").len(), 2);

        // 4. Stale cache + network failure -> Unavailable (never silent empty or stale lie).
        let failing =
            FakeRunner::new().on(&argv, fixture_err(6, "curl: (6) Could not resolve host"));
        let r4 = fetch_transitions_at(&failing, tmp.path(), t_stale, CACHE_TTL);
        assert!(
            matches!(r4, FeedResult::Unavailable(ref m) if m.contains("Could not resolve host"))
        );
    }

    #[test]
    fn html_response_returns_unavailable_and_does_not_poison_cache() {
        let tmp = TempDir::new("transitions-html").expect("tmp");
        let cmd = fetch_cmd(TRANSITIONS_URL, MAX_TRANSITIONS_BYTES);
        let argv_owned = cmd.argv();
        let argv: Vec<&str> = argv_owned.iter().map(String::as_str).collect();

        let fake = FakeRunner::new().on(
            &argv,
            fixture_ok("<!DOCTYPE html><html><body>502 Bad Gateway</body></html>"),
        );
        let res = fetch_transitions(&fake, tmp.path());
        assert!(matches!(res, FeedResult::Unavailable(ref m) if m.contains("HTML")));
        assert!(!tmp.path().join(TRANSITIONS_CACHE_FILE).exists());
    }

    #[test]
    fn excuses_cache_serves_different_wanted_sources_without_refetch() {
        let tmp = TempDir::new("excuses-cache").expect("tmp");
        let cmd = fetch_cmd(EXCUSES_URL, MAX_EXCUSES_BYTES);
        let argv_owned = cmd.argv();
        let argv: Vec<&str> = argv_owned.iter().map(String::as_str).collect();
        let fake = FakeRunner::new().on(&argv, fixture_ok(SAMPLE_EXCUSES));

        let t0 = SystemTime::now();
        let w1 = BTreeSet::from(["gimp".into()]);
        let r1 = fetch_excuses_at(&fake, tmp.path(), &w1, t0, CACHE_TTL);
        assert!(matches!(r1, FeedResult::Fresh(ref m) if m.contains_key("gimp")));
        assert_eq!(fake.calls_to("curl").len(), 1);
        assert_eq!(mode(&tmp.path().join(EXCUSES_CACHE_FILE)), 0o600);

        let w2 = BTreeSet::from(["bash".into()]);
        let r2 = fetch_excuses_at(
            &fake,
            tmp.path(),
            &w2,
            t0 + Duration::from_secs(60),
            CACHE_TTL,
        );
        assert!(matches!(r2, FeedResult::Cached(ref m) if m.contains_key("bash")));
        assert_eq!(fake.calls_to("curl").len(), 1);
    }

    struct TimeoutRunner;
    impl CommandRunner for TimeoutRunner {
        fn run(&self, _: &Cmd) -> io::Result<Output> {
            Ok(Output {
                code: None,
                timed_out: true,
                ..Output::default()
            })
        }
    }

    #[test]
    fn missing_curl_and_timeout_are_unavailable() {
        let tmp = TempDir::new("transitions-err").expect("tmp");
        let missing = FakeRunner::new().not_installed(CURL);
        assert!(matches!(
            fetch_transitions(&missing, tmp.path()),
            FeedResult::Unavailable(m) if m.contains("not installed")
        ));
        assert!(matches!(
            fetch_transitions(&TimeoutRunner, tmp.path()),
            FeedResult::Unavailable(m) if m.contains("timed out")
        ));
    }

    #[test]
    fn corrupt_cache_refreshes_and_planted_symlink_is_not_followed() {
        let tmp = TempDir::new("transitions-sec").expect("tmp");
        let cmd = fetch_cmd(TRANSITIONS_URL, MAX_TRANSITIONS_BYTES);
        let argv_owned = cmd.argv();
        let argv: Vec<&str> = argv_owned.iter().map(String::as_str).collect();
        let fake = FakeRunner::new().on(&argv, fixture_ok(SAMPLE_MAPPING_TRANSITIONS));

        // Corrupt HTML in cache within TTL must NOT be returned as Cached.
        let cache_file = tmp.path().join(TRANSITIONS_CACHE_FILE);
        std::fs::write(&cache_file, "<html>corrupt</html>").expect("write");
        let res = fetch_transitions(&fake, tmp.path());
        assert!(matches!(res, FeedResult::Fresh(ref v) if v.len() == 2));
        assert_eq!(fake.calls_to("curl").len(), 1);

        // Planted symlink at cache path must be replaced atomically, never followed.
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, "untouched").expect("victim");
        std::fs::remove_file(&cache_file).expect("rm");
        std::os::unix::fs::symlink(&victim, &cache_file).expect("symlink");

        let res2 = fetch_transitions(&fake, tmp.path());
        assert!(matches!(res2, FeedResult::Fresh(ref v) if v.len() == 2));
        assert_eq!(std::fs::read_to_string(&victim).expect("r"), "untouched");
        assert!(
            !std::fs::symlink_metadata(&cache_file)
                .expect("meta")
                .file_type()
                .is_symlink()
        );
        assert_eq!(mode(&cache_file), 0o600);
    }

    #[test]
    fn excuses_supports_item_name_fallback_and_direct_age() {
        let yaml = "\
sources:
  - item-name: mesa
    age: 4
    new-version: 24.3-1
    can-update: false
    excuses:
      - \"Too young, only 4 of 5 days old\"
";
        let wanted = BTreeSet::from(["mesa".into()]);
        let map = parse_excuses(yaml, &wanted).expect("excuses");
        let mesa = map.get("mesa").expect("mesa");
        assert_eq!(mesa.age_days, Some(4));
        assert_eq!(mesa.new_version.as_deref(), Some("24.3-1"));
        assert!(mesa.policy_blocked);
        assert_eq!(mesa.reasons, ["Too young, only 4 of 5 days old"]);
    }
}
