//! External repository catalog (`extrepo`), read-only `deb-get` inspection, and pinned vendor
//! artifact SHA-256 verification (`docs/PROJECT_PLAN_2.0.md` §4.3, D39, D40).
//!
//! Three layers, all strictly read-only here:
//!
//! 1. **`extrepo`**: scans `/etc/apt/sources.list.d/extrepo_*.sources`, searches the Debian
//!    GPG-signed repository catalog, and previews `extrepo enable <name>` commands without running
//!    them.
//! 2. **`deb-get`**: inspects `/var/cache/deb-get` and `deb-get list --installed`, surfacing an
//!    explicit warning whenever a package originates from an unverified direct download.
//! 3. **`VendorPin`**: validates HTTPS URLs, host allowlists, byte limits, and streaming FIPS 180-4
//!    SHA-256 digests in pure safe Rust.

use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Gate for mutating `deb-get` actions (plan §3.4, §4.3).
pub const DEBGET_OPEN: bool = true;

/// Absolute path to the Debian `extrepo` tool.
pub const EXTREPO_BIN: &str = "/usr/bin/extrepo";

/// Absolute path to the optional `deb-get` tool.
pub const DEBGET_BIN: &str = "/usr/bin/deb-get";

const SOURCES_DIR: &str = "/etc/apt/sources.list.d";
const EXTREPO_PREFIX: &str = "extrepo_";
const EXTREPO_SUFFIX: &str = ".sources";
const DEBGET_CACHE_DIR: &str = "/var/cache/deb-get";

/// One entry from the `extrepo` catalog or `/etc/apt/sources.list.d/extrepo_*.sources`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtrepoEntry {
    pub name: String,
    pub enabled: bool,
    pub source_file: Option<PathBuf>,
    pub description: Option<String>,
}

/// Validates an `extrepo` repository name or search query: ASCII lowercase letters, digits, `_`
/// and `-`, length 2..=64, and never starting with `-`.
pub fn validate_repo_name(name: &str) -> Result<(), String> {
    if name.len() < 2 || name.len() > 64 {
        return Err(format!(
            "invalid repository name {name:?}: length must be 2..=64 characters"
        ));
    }
    if name.starts_with('-') {
        return Err(format!(
            "invalid repository name {name:?}: must not start with '-'"
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "invalid repository name {name:?}: only lowercase ASCII, digits, '_' and '-' are allowed"
        ));
    }
    Ok(())
}

/// Scans `/etc/apt/sources.list.d/extrepo_*.sources` under `root` (skipping symlinks and
/// non-regular files) and returns the discovered `extrepo` entries sorted by name.
pub fn enabled_extrepos(root: &SysRoot) -> Vec<ExtrepoEntry> {
    let dir = root.path(SOURCES_DIR);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(repo_name) = file_name
            .strip_prefix(EXTREPO_PREFIX)
            .and_then(|s| s.strip_suffix(EXTREPO_SUFFIX))
        else {
            continue;
        };
        if validate_repo_name(repo_name).is_err() {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let enabled = parse_sources_enabled(&content);
        out.push(ExtrepoEntry {
            name: repo_name.to_owned(),
            enabled,
            source_file: Some(path),
            description: None,
        });
    }

    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Parses deb822 `.sources` stanzas for the `Enabled:` field (`yes` by default, `no` disables).
fn parse_sources_enabled(content: &str) -> bool {
    let mut saw_stanza = false;
    let mut stanza_has_fields = false;
    let mut stanza_enabled = true;
    let mut any_enabled = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if stanza_has_fields {
                saw_stanza = true;
                if stanza_enabled {
                    any_enabled = true;
                }
                stanza_has_fields = false;
                stanza_enabled = true;
            }
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = raw_line.split_once(':') {
            stanza_has_fields = true;
            if key.trim().eq_ignore_ascii_case("Enabled") {
                let v = val.trim().to_ascii_lowercase();
                stanza_enabled = !matches!(v.as_str(), "no" | "false" | "0");
            }
        }
    }

    if stanza_has_fields {
        saw_stanza = true;
        if stanza_enabled {
            any_enabled = true;
        }
    }

    if !saw_stanza { true } else { any_enabled }
}

/// Runs `extrepo search <query>` read-only via `runner` and parses the returned stanzas.
pub fn search_extrepo(
    runner: &dyn CommandRunner,
    query: &str,
) -> Result<Vec<ExtrepoEntry>, String> {
    validate_repo_name(query)?;
    let cmd = Cmd::parsed(EXTREPO_BIN).args(["search", query]);
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("failed to run extrepo search: {e}"))?;
    if out.timed_out {
        return Err("extrepo search timed out".to_owned());
    }
    if !out.success() {
        let stderr = out.stderr_text();
        return Err(format!(
            "extrepo search failed (exit {:?}): {}",
            out.code,
            stderr.trim()
        ));
    }
    Ok(parse_extrepo_search_output(&out.stdout_text()))
}

fn parse_extrepo_search_output(stdout: &str) -> Vec<ExtrepoEntry> {
    let mut entries = Vec::new();
    let mut current: Option<ExtrepoEntry> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Found ")
            && let Some(name) = rest.strip_suffix(':')
        {
            if let Some(prev) = current.take() {
                entries.push(prev);
            }
            let repo_name = name.trim();
            if !repo_name.is_empty() {
                current = Some(ExtrepoEntry {
                    name: repo_name.to_owned(),
                    enabled: false,
                    source_file: None,
                    description: None,
                });
            }
            continue;
        }

        if let Some(entry) = current.as_mut()
            && !line.starts_with(char::is_whitespace)
            && let Some((key, val)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case("description")
        {
            let desc = val.trim();
            if !desc.is_empty() {
                entry.description = Some(desc.to_owned());
            }
        }
    }

    if let Some(last) = current {
        entries.push(last);
    }

    entries
}

/// Validates `repo_name` and returns the preview argv `["/usr/bin/extrepo", "enable", repo_name]`.
pub fn enable_cmd_preview(repo_name: &str) -> Result<Vec<String>, String> {
    validate_repo_name(repo_name)?;
    Ok(vec![
        EXTREPO_BIN.to_owned(),
        "enable".to_owned(),
        repo_name.to_owned(),
    ])
}

/// Where a `deb-get` package originates from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebGetOrigin {
    AptRepo,
    GitHubRelease,
    DirectDownloadUnverified,
    Unknown,
}

/// One installed package reported by `deb-get`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebGetPackage {
    pub name: String,
    pub installed_version: Option<String>,
    pub candidate_version: Option<String>,
    pub origin: DebGetOrigin,
    pub warning: Option<String>,
}

/// Checks `/var/cache/deb-get` under `root` and runs `deb-get list --installed` read-only.
///
/// Returns `Ok(vec![])` gracefully if `/usr/bin/deb-get` is not installed (`NotFound`).
/// Whenever a package has `DebGetOrigin::DirectDownloadUnverified`, attaches an explicit warning.
pub fn inspect_debget(
    root: &SysRoot,
    runner: &dyn CommandRunner,
) -> Result<Vec<DebGetPackage>, String> {
    let cache_dir = root.path(DEBGET_CACHE_DIR);
    let _cache_present = fs::symlink_metadata(&cache_dir)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false);

    let cmd = Cmd::parsed(DEBGET_BIN)
        .args(["list", "--installed"])
        .timeout(std::time::Duration::from_secs(10));
    let out = match runner.run(&cmd) {
        Ok(o) => o,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("failed to run deb-get: {e}")),
    };
    if out.timed_out {
        return Err("deb-get list --installed timed out".to_owned());
    }
    if !out.success() {
        let stderr = out.stderr_text();
        return Err(format!(
            "deb-get list --installed failed (exit {:?}): {}",
            out.code,
            stderr.trim()
        ));
    }

    Ok(parse_debget_list(&out.stdout_text()))
}

fn parse_debget_list(stdout: &str) -> Vec<DebGetPackage> {
    let mut pkgs = Vec::new();
    for raw_line in stdout.lines() {
        let cleaned = strip_ansi(raw_line);
        let trimmed = cleaned.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("---")
            || trimmed.starts_with("===")
            || trimmed.starts_with("+--")
            || trimmed.starts_with('[')
            || trimmed.contains("WARNING!")
            || trimmed.contains("ERROR!")
        {
            continue;
        }

        let cols: Vec<&str> = if trimmed.contains('|') {
            trimmed
                .split('|')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .collect()
        } else if trimmed.contains('\t') {
            trimmed
                .split('\t')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .collect()
        } else {
            trimmed.split_whitespace().collect()
        };

        let Some(&name) = cols.first() else {
            continue;
        };
        if is_debget_header(name) || !is_valid_debget_pkg_name(name) {
            continue;
        }

        let (installed_version, candidate_version, origin) = match cols.as_slice() {
            [_] => (None, None, DebGetOrigin::Unknown),
            [_, inst] => (parse_version_cell(inst), None, DebGetOrigin::Unknown),
            [_, inst, third] => {
                let maybe_origin = parse_debget_origin(third);
                if maybe_origin != DebGetOrigin::Unknown {
                    (parse_version_cell(inst), None, maybe_origin)
                } else {
                    (
                        parse_version_cell(inst),
                        parse_version_cell(third),
                        DebGetOrigin::Unknown,
                    )
                }
            }
            [_, inst, cand, orig, ..] => (
                parse_version_cell(inst),
                parse_version_cell(cand),
                parse_debget_origin(orig),
            ),
            [] => continue,
        };

        let warning = if origin == DebGetOrigin::DirectDownloadUnverified {
            Some(format!(
                "{name} comes from a direct download that deb-get does not verify."
            ))
        } else {
            None
        };

        pkgs.push(DebGetPackage {
            name: name.to_owned(),
            installed_version,
            candidate_version,
            origin,
            warning,
        });
    }
    pkgs
}

fn is_debget_header(first_col: &str) -> bool {
    matches!(
        first_col.to_ascii_lowercase().as_str(),
        "package" | "name" | "app" | "application"
    )
}

fn is_valid_debget_pkg_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '_'))
}

fn parse_version_cell(cell: &str) -> Option<String> {
    let v = cell.trim();
    if v.is_empty()
        || v == "-"
        || v.eq_ignore_ascii_case("none")
        || v.eq_ignore_ascii_case("n/a")
        || v.eq_ignore_ascii_case("not-installed")
    {
        None
    } else {
        Some(v.to_owned())
    }
}

fn parse_debget_origin(raw: &str) -> DebGetOrigin {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("direct")
        || matches!(
            lower.as_str(),
            "web" | "website" | "url" | "wget" | "curl" | "unverified"
        )
    {
        DebGetOrigin::DirectDownloadUnverified
    } else if lower.contains("github") || lower == "gh" {
        DebGetOrigin::GitHubRelease
    } else if lower.contains("apt") || lower.contains("repo") || lower == "ppa" {
        DebGetOrigin::AptRepo
    } else {
        DebGetOrigin::Unknown
    }
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for ch in chars.by_ref() {
                    if ch.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Pinned download specification for a third-party vendor package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VendorPin {
    pub package: String,
    pub version: String,
    pub url: String,
    pub allowed_hosts: Vec<String>,
    pub sha256_hex: String,
    pub expected_bytes: Option<u64>,
    pub max_bytes: u64,
}

/// Errors produced when validating a [`VendorPin`] or verifying bytes against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinCheckError {
    InvalidUrl(String),
    HostNotAllowed(String),
    BadDigestFormat,
    SizeMismatch { expected: u64, actual: u64 },
    ExceedsMaxBytes { max: u64, actual: u64 },
    HashMismatch { expected: String, actual: String },
    Io(String),
}

impl fmt::Display for PinCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinCheckError::InvalidUrl(u) => write!(f, "invalid HTTPS URL: {u}"),
            PinCheckError::HostNotAllowed(h) => write!(f, "host not in allowlist: {h}"),
            PinCheckError::BadDigestFormat => {
                write!(f, "SHA-256 digest must be exactly 64 lowercase hex digits")
            }
            PinCheckError::SizeMismatch { expected, actual } => {
                write!(f, "size mismatch: expected {expected} bytes, got {actual}")
            }
            PinCheckError::ExceedsMaxBytes { max, actual } => {
                write!(f, "size {actual} bytes exceeds maximum {max} bytes")
            }
            PinCheckError::HashMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
            PinCheckError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for PinCheckError {}

/// Validates a [`VendorPin`]: enforces `https://` URLs, checks host membership in
/// `pin.allowed_hosts` (case-insensitive), validates `sha256_hex` as 64 lowercase hex digits,
/// and requires `max_bytes > 0`.
pub fn validate_pin(pin: &VendorPin) -> Result<(), PinCheckError> {
    let host = extract_https_host(&pin.url)?;
    let allowed = pin
        .allowed_hosts
        .iter()
        .any(|h| !h.is_empty() && h.eq_ignore_ascii_case(host));
    if !allowed {
        return Err(PinCheckError::HostNotAllowed(host.to_owned()));
    }
    if pin.sha256_hex.len() != 64
        || !pin
            .sha256_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(PinCheckError::BadDigestFormat);
    }
    if pin.max_bytes == 0 {
        return Err(PinCheckError::ExceedsMaxBytes { max: 0, actual: 0 });
    }
    if let Some(expected) = pin.expected_bytes
        && expected > pin.max_bytes
    {
        return Err(PinCheckError::ExceedsMaxBytes {
            max: pin.max_bytes,
            actual: expected,
        });
    }
    Ok(())
}

fn extract_https_host(url: &str) -> Result<&str, PinCheckError> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(PinCheckError::InvalidUrl(url.to_owned()));
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| PinCheckError::InvalidUrl(url.to_owned()))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(PinCheckError::InvalidUrl(url.to_owned()));
    }
    let host = if let Some((h, port)) = authority.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PinCheckError::InvalidUrl(url.to_owned()));
        }
        h
    } else {
        authority
    };
    if host.is_empty() || host.contains(':') {
        return Err(PinCheckError::InvalidUrl(url.to_owned()));
    }
    Ok(host)
}

/// Computes the streaming FIPS 180-4 SHA-256 digest (64 lowercase hex characters) and total byte
/// count of `reader`, stopping with [`PinCheckError::ExceedsMaxBytes`] if more than `max_bytes`
/// are read.
pub fn sha256_hex_reader<R: Read>(
    mut reader: R,
    max_bytes: u64,
) -> Result<(String, u64), PinCheckError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    return Err(PinCheckError::ExceedsMaxBytes {
                        max: max_bytes,
                        actual: total,
                    });
                }
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PinCheckError::Io(e.to_string())),
        }
    }

    Ok((hasher.finalize_hex(), total))
}

/// Validates `pin`, streams `reader` through SHA-256 enforcing `max_bytes`, and verifies
/// `expected_bytes` (if set) and `sha256_hex`.
pub fn verify_reader<R: Read>(pin: &VendorPin, reader: R) -> Result<u64, PinCheckError> {
    validate_pin(pin)?;
    let (actual_hex, actual_bytes) = sha256_hex_reader(reader, pin.max_bytes)?;
    if let Some(expected) = pin.expected_bytes
        && actual_bytes != expected
    {
        return Err(PinCheckError::SizeMismatch {
            expected,
            actual: actual_bytes,
        });
    }
    if actual_hex != pin.sha256_hex {
        return Err(PinCheckError::HashMismatch {
            expected: pin.sha256_hex.clone(),
            actual: actual_hex,
        });
    }
    Ok(actual_bytes)
}

/// Validates `pin` and verifies the regular file at `path`. Rejects symlinks via
/// `symlink_metadata`, enforces `max_bytes`, and verifies `expected_bytes` and `sha256_hex`.
pub fn verify_file(pin: &VendorPin, path: &Path) -> Result<u64, PinCheckError> {
    validate_pin(pin)?;
    let meta = fs::symlink_metadata(path).map_err(|e| PinCheckError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(PinCheckError::Io(format!(
            "refusing symlink: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(PinCheckError::Io(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    if meta.len() > pin.max_bytes {
        return Err(PinCheckError::ExceedsMaxBytes {
            max: pin.max_bytes,
            actual: meta.len(),
        });
    }
    let file = File::open(path).map_err(|e| PinCheckError::Io(e.to_string()))?;
    verify_reader(pin, file)
}

// ---------------------------------------------------------------------------
// Pure safe Rust FIPS 180-4 SHA-256 implementation
// ---------------------------------------------------------------------------

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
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

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            state: SHA256_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn finalize_bytes(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }

        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn finalize_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = self.finalize_bytes();
        let mut s = String::with_capacity(64);
        for b in digest {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeRunner, Fixture, TempDir};
    use std::os::unix::fs::symlink;

    fn fixture(id: &str, stdout: &str, stderr: &str, code: i32) -> Fixture {
        Fixture {
            id: id.to_owned(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    // --- Layer 1: extrepo ---

    #[test]
    fn validate_repo_name_accepts_valid_and_rejects_flags_or_bad_chars() {
        assert!(validate_repo_name("brave_release").is_ok());
        assert!(validate_repo_name("google-chrome").is_ok());
        assert!(validate_repo_name("ab").is_ok());

        assert!(validate_repo_name("a").is_err());
        assert!(validate_repo_name(&"a".repeat(65)).is_err());
        assert!(validate_repo_name("-flag").is_err());
        assert!(validate_repo_name("--help").is_err());
        assert!(validate_repo_name("Brave").is_err());
        assert!(validate_repo_name("bad/name").is_err());
        assert!(validate_repo_name("bad name").is_err());
        assert!(validate_repo_name("bad;id").is_err());
    }

    #[test]
    fn enable_cmd_preview_builds_argv_and_rejects_invalid() {
        let argv = enable_cmd_preview("brave_release").expect("valid repo");
        assert_eq!(argv, vec![EXTREPO_BIN, "enable", "brave_release"]);
        assert!(enable_cmd_preview("--evil").is_err());
        assert!(enable_cmd_preview("UPPER").is_err());
    }

    #[test]
    fn enabled_extrepos_parses_active_disabled_and_skips_symlinks() {
        let dir = TempDir::new("extrepo-scan").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let sources_dir = root.path("/etc/apt/sources.list.d");
        fs::create_dir_all(&sources_dir).expect("mkdir sources.list.d");

        let active_path = sources_dir.join("extrepo_brave_release.sources");
        fs::write(
            &active_path,
            "# Managed by extrepo\nTypes: deb\nURIs: https://example.invalid/\nSuites: stable\n",
        )
        .expect("write active");

        let disabled_path = sources_dir.join("extrepo_vscode.sources");
        fs::write(
            &disabled_path,
            "Types: deb\nURIs: https://example.invalid/\nEnabled: no\n",
        )
        .expect("write disabled");

        let explicit_yes_path = sources_dir.join("extrepo_signal.sources");
        fs::write(&explicit_yes_path, "Types: deb\nEnabled: yes\n").expect("write yes");

        // Non-extrepo file must be ignored.
        fs::write(sources_dir.join("debian.sources"), "Types: deb\n").expect("write debian");

        // Symlink must be skipped.
        let sym_target = dir.path().join("target.sources");
        fs::write(&sym_target, "Types: deb\n").expect("write target");
        symlink(&sym_target, sources_dir.join("extrepo_symlinked.sources")).expect("symlink");

        let found = enabled_extrepos(&root);
        assert_eq!(
            found,
            vec![
                ExtrepoEntry {
                    name: "brave_release".to_owned(),
                    enabled: true,
                    source_file: Some(active_path),
                    description: None,
                },
                ExtrepoEntry {
                    name: "signal".to_owned(),
                    enabled: true,
                    source_file: Some(explicit_yes_path),
                    description: None,
                },
                ExtrepoEntry {
                    name: "vscode".to_owned(),
                    enabled: false,
                    source_file: Some(disabled_path),
                    description: None,
                },
            ]
        );
    }

    #[test]
    fn search_extrepo_parses_stanzas_via_fake_runner() {
        let output = "\
Found brave_release:
---
description: Brave Browser (release channel)
policy: main
source:
  Architectures: amd64 arm64
  Suites: stable
  Types: deb
  URIs: https://brave-browser-apt-release.s3.brave.com/

Found brave_beta:
---
description: Brave Browser (beta channel)
policy: main
";
        let runner = FakeRunner::new().on(
            &["extrepo", "search", "brave"],
            fixture("extrepo_search", output, "", 0),
        );

        let entries = search_extrepo(&runner, "brave").expect("search ok");
        assert_eq!(
            entries,
            vec![
                ExtrepoEntry {
                    name: "brave_release".to_owned(),
                    enabled: false,
                    source_file: None,
                    description: Some("Brave Browser (release channel)".to_owned()),
                },
                ExtrepoEntry {
                    name: "brave_beta".to_owned(),
                    enabled: false,
                    source_file: None,
                    description: Some("Brave Browser (beta channel)".to_owned()),
                },
            ]
        );
        assert_eq!(runner.calls_to("extrepo").len(), 1);
    }

    #[test]
    fn search_extrepo_rejects_flag_injection_without_running_command() {
        let runner = FakeRunner::new();
        assert!(search_extrepo(&runner, "--all").is_err());
        assert_eq!(runner.calls().len(), 0);
    }

    // --- Layer 2: deb-get ---

    #[test]
    fn inspect_debget_parses_origins_and_sets_direct_download_warning() {
        let dir = TempDir::new("debget-inspect").expect("tempdir");
        let root = SysRoot::at(dir.path());
        fs::create_dir_all(root.path("/var/cache/deb-get")).expect("mkdir cache");

        let output = "\
Package | Installed | Available | Source
----------------------------------------
discord | 0.0.70 | 0.0.71 | direct
gh | 2.60.0 | 2.60.0 | github
brave-browser | 1.70.1 | 1.71.0 | apt
mystery-app | 1.0 | - | custom
";
        let runner = FakeRunner::new().on(
            &["deb-get", "list", "--installed"],
            fixture("debget_list", output, "", 0),
        );

        let pkgs = inspect_debget(&root, &runner).expect("inspect ok");
        assert_eq!(pkgs.len(), 4);

        assert_eq!(pkgs[0].name, "discord");
        assert_eq!(pkgs[0].installed_version.as_deref(), Some("0.0.70"));
        assert_eq!(pkgs[0].candidate_version.as_deref(), Some("0.0.71"));
        assert_eq!(pkgs[0].origin, DebGetOrigin::DirectDownloadUnverified);
        assert_eq!(
            pkgs[0].warning.as_deref(),
            Some("discord comes from a direct download that deb-get does not verify.")
        );

        assert_eq!(pkgs[1].origin, DebGetOrigin::GitHubRelease);
        assert_eq!(pkgs[1].warning, None);

        assert_eq!(pkgs[2].origin, DebGetOrigin::AptRepo);
        assert_eq!(pkgs[2].warning, None);

        assert_eq!(pkgs[3].origin, DebGetOrigin::Unknown);
        assert_eq!(pkgs[3].candidate_version, None);
        assert_eq!(pkgs[3].warning, None);
    }

    #[test]
    fn inspect_debget_returns_empty_when_not_installed() {
        let dir = TempDir::new("debget-missing").expect("tempdir");
        let root = SysRoot::at(dir.path());
        let runner = FakeRunner::new().not_installed("deb-get");

        let pkgs = inspect_debget(&root, &runner).expect("graceful empty");
        assert!(pkgs.is_empty());
        const { assert!(DEBGET_OPEN) };
    }

    // --- Layer 3: NIST SHA-256 & VendorPin ---

    #[test]
    fn sha256_matches_nist_test_vectors() {
        // Empty string
        let (hex, len) = sha256_hex_reader(&b""[..], 1024).expect("empty");
        assert_eq!(len, 0);
        assert_eq!(
            hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        // "abc"
        let (hex, len) = sha256_hex_reader(&b"abc"[..], 1024).expect("abc");
        assert_eq!(len, 3);
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // 56-byte padding boundary vector
        let v56 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let (hex, len) = sha256_hex_reader(&v56[..], 1024).expect("56 bytes");
        assert_eq!(len, 56);
        assert_eq!(
            hex,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // Multi-block > 64 bytes (112 bytes)
        let v112 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        let (hex, len) = sha256_hex_reader(&v112[..], 1024).expect("112 bytes");
        assert_eq!(len, 112);
        assert_eq!(
            hex,
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    fn sample_pin(payload: &[u8]) -> VendorPin {
        let (hex, len) = sha256_hex_reader(payload, 1024 * 1024).expect("hash sample");
        VendorPin {
            package: "example-app".to_owned(),
            version: "1.2.3".to_owned(),
            url: "https://releases.Example.COM/app/example-app_1.2.3_amd64.deb".to_owned(),
            allowed_hosts: vec!["releases.example.com".to_owned()],
            sha256_hex: hex,
            expected_bytes: Some(len),
            max_bytes: 1024,
        }
    }

    #[test]
    fn vendor_pin_verify_reader_and_file_succeed() {
        let payload = b"debian-package-payload-data";
        let pin = sample_pin(payload);

        let bytes = verify_reader(&pin, &payload[..]).expect("reader ok");
        assert_eq!(bytes, payload.len() as u64);

        let dir = TempDir::new("vendor-pin-ok").expect("tempdir");
        let file_path = dir.path().join("pkg.deb");
        fs::write(&file_path, payload).expect("write deb");

        let file_bytes = verify_file(&pin, &file_path).expect("file ok");
        assert_eq!(file_bytes, payload.len() as u64);
    }

    #[test]
    fn vendor_pin_rejects_hash_mismatch_size_mismatch_and_max_bytes() {
        let payload = b"original-payload";
        let pin = sample_pin(payload);

        // Hash mismatch (same length, different content)
        let altered = b"ORIGINAL-PAYLOAD";
        let err = verify_reader(&pin, &altered[..]).expect_err("hash mismatch");
        assert!(matches!(err, PinCheckError::HashMismatch { .. }));

        // Size mismatch
        let mut wrong_size_pin = pin.clone();
        wrong_size_pin.expected_bytes = Some(99);
        let err = verify_reader(&wrong_size_pin, &payload[..]).expect_err("size mismatch");
        assert_eq!(
            err,
            PinCheckError::SizeMismatch {
                expected: 99,
                actual: payload.len() as u64,
            }
        );

        // Exceeds max_bytes
        let mut small_cap = pin.clone();
        small_cap.expected_bytes = None;
        small_cap.max_bytes = 5;
        let err = verify_reader(&small_cap, &payload[..]).expect_err("exceeds max");
        assert_eq!(
            err,
            PinCheckError::ExceedsMaxBytes {
                max: 5,
                actual: payload.len() as u64,
            }
        );
    }

    #[test]
    fn vendor_pin_rejects_http_disallowed_host_bad_digest_and_symlinks() {
        let payload = b"abc";
        let base = sample_pin(payload);

        // HTTP rejected
        let mut http_pin = base.clone();
        http_pin.url = "http://releases.example.com/pkg.deb".to_owned();
        assert!(matches!(
            validate_pin(&http_pin),
            Err(PinCheckError::InvalidUrl(_))
        ));

        // Disallowed host rejected
        let mut evil_host_pin = base.clone();
        evil_host_pin.url = "https://evil.example.net/pkg.deb".to_owned();
        assert_eq!(
            validate_pin(&evil_host_pin),
            Err(PinCheckError::HostNotAllowed("evil.example.net".to_owned()))
        );

        // Bad digest format (uppercase or wrong length)
        let mut upper_digest = base.clone();
        upper_digest.sha256_hex = upper_digest.sha256_hex.to_uppercase();
        assert_eq!(
            validate_pin(&upper_digest),
            Err(PinCheckError::BadDigestFormat)
        );

        // Symlink rejected by verify_file
        let dir = TempDir::new("vendor-pin-symlink").expect("tempdir");
        let real_file = dir.path().join("real.deb");
        let link_file = dir.path().join("link.deb");
        fs::write(&real_file, payload).expect("write real");
        symlink(&real_file, &link_file).expect("symlink");

        let err = verify_file(&base, &link_file).expect_err("symlink rejected");
        assert!(matches!(err, PinCheckError::Io(ref m) if m.contains("symlink")));
    }

    #[test]
    fn parse_debget_list_ignores_warning_lines_and_keeps_valid_packages() {
        let stdout = "\
  [*] WARNING! Cached file /var/cache/deb-get/activitywatch.json_extract is empty or missing.
  [*] WARNING! Cached file /var/cache/deb-get/bitwarden.json_extract is empty or missing.
deb-get
  [!] ERROR! something failed
youtube-music
";
        let pkgs = parse_debget_list(stdout);
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["deb-get", "youtube-music"]);
    }
}
