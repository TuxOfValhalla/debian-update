//! Self-update checker, passive TTL cache, and verified `.deb` stager for DebianUpdate.
//!
//! Pure-Rust, fail-closed, and unprivileged:
//! * Queries the GitHub Releases API (`TuxOfValhalla/debian-update`) via `/usr/bin/curl` through
//!   [`CommandRunner`] with strict HTTPS (`--proto =https --proto-redir =https --tlsv1.2`),
//!   explicit timeouts, and bounded response sizes.
//! * Skips `draft: true` releases and handles both stable releases and `prerelease: true` betas.
//! * Normalizes GitHub tags (e.g. `v26.12.2-beta` -> `26.12.2~beta`, `v26.12.2-1` -> `26.12.2-1`)
//!   and compares strictly against [`CURRENT_VERSION`] with [`crate::debver::compare`].
//! * Selects the matching `debian-update_*_amd64.deb` asset and extracts its trusted SHA-256
//!   digest from GitHub's `asset.digest` (`sha256:...`) and/or a companion `SHA256SUMS` asset,
//!   cross-verifying whenever both are present and failing closed on mismatch or missing hash.
//! * Caches check results passively in `$XDG_CACHE_HOME/debian-update/app_update.json` (6-hour
//!   TTL, symlink-safe, bounded read, atomic `0600` write) for zero idle wakeups.
//! * Downloads and SHA-256 verifies the `.deb` unprivileged in a caller-provided staging directory
//!   ready for [`crate::helper::HelperRequest::InstallLocalDeb`].

use crate::debbuild;
use crate::debver;
use crate::runner::{Cmd, CommandRunner};
use std::cmp::Ordering;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Upstream GitHub repository slug (`owner/repo`).
pub const GITHUB_REPO: &str = "TuxOfValhalla/debian-update";

/// GitHub REST API endpoint listing the 10 most recent releases (includes prereleases).
pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/TuxOfValhalla/debian-update/releases?per_page=10";

/// Current compiled DebianUpdate version (`[workspace.package] version`).
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Absolute path to `curl` on Debian.
pub const CURL_BIN: &str = "/usr/bin/curl";

/// Default passive cache TTL (6 hours).
pub const CACHE_TTL: Duration = Duration::from_secs(6 * 3600);

/// Cache file name under `$XDG_CACHE_HOME/debian-update/`.
pub const CACHE_FILE_NAME: &str = "app_update.json";

/// Maximum permitted byte size for the GitHub releases JSON list (512 KiB).
pub const MAX_RELEASES_JSON_BYTES: usize = 512 * 1024;

/// Maximum permitted byte size for a `SHA256SUMS` release asset (64 KiB).
pub const MAX_SHA256SUMS_BYTES: usize = 64 * 1024;

/// Maximum permitted byte size for the local cache JSON file (64 KiB).
pub const MAX_CACHE_JSON_BYTES: u64 = 64 * 1024;

/// Maximum permitted byte size for a staged `debian-update_*_amd64.deb` package (256 MiB).
pub const MAX_DEB_BYTES: u64 = 256 * 1024 * 1024;

/// Timeout for GitHub metadata API and `SHA256SUMS` fetches.
pub const API_TIMEOUT: Duration = Duration::from_secs(15);

/// Timeout for downloading the `.deb` asset.
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);

/// File mode for cached check files (owner read/write only).
const CACHE_FILE_MODE: u32 = 0o600;
/// Directory mode when creating a missing cache directory.
const CACHE_DIR_MODE: u32 = 0o700;
/// File mode for staged `.deb` files readable by `debian-update-helper`.
const STAGED_DEB_MODE: u32 = 0o644;

/// Allowed HTTPS hosts for GitHub release pages and downloadable release assets.
const ALLOWED_GITHUB_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Validated metadata for a newer DebianUpdate release available on GitHub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfUpdateRelease {
    /// Raw GitHub release tag (e.g. `"v26.12.2"` or `"v26.12.2-beta"`).
    pub tag_name: String,
    /// Normalized Debian version string used for `debver::compare` (e.g. `"26.12.2~beta"`).
    pub version: String,
    /// Human-readable version without leading `v` (e.g. `"26.12.2"` or `"26.12.2-beta"`).
    pub display_version: String,
    /// True when GitHub marks this release as `prerelease: true`.
    pub prerelease: bool,
    /// Release HTML page URL pinned to GitHub HTTPS hosts.
    pub html_url: String,
    /// Optional ISO-8601 publication timestamp from GitHub.
    pub published_at: Option<String>,
    /// Selected `debian-update_*_amd64.deb` asset filename.
    pub deb_asset_name: String,
    /// Validated HTTPS download URL for the `.deb` asset.
    pub deb_download_url: String,
    /// Verified lowercase 64-char hex SHA-256 digest of the `.deb` asset.
    pub sha256: String,
}

/// Passive TTL cache entry stored at `$XDG_CACHE_HOME/debian-update/app_update.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedSelfUpdateCheck {
    /// UNIX timestamp (seconds) when the check completed.
    pub checked_at_unix: u64,
    /// Application version that performed the check (invalidates cache after upgrade).
    pub current_version: String,
    /// Newer release found, or `None` when up to date.
    pub available: Option<SelfUpdateRelease>,
}

/// Errors returned by self-update discovery, caching, and `.deb` staging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelfUpdateError {
    /// Failed to spawn `/usr/bin/curl` or encountered a runner I/O error.
    SpawnFailed(String),
    /// `/usr/bin/curl` exceeded its timeout.
    TimedOut,
    /// `/usr/bin/curl` exited with a non-zero status code.
    CurlFailed {
        /// Exit code returned by `curl`, if terminated normally.
        code: Option<i32>,
        /// Trimmed stderr message from `curl`.
        stderr: String,
    },
    /// Response payload exceeded its configured byte cap.
    ResponseTooLarge {
        /// Observed size in bytes.
        bytes: usize,
        /// Configured upper bound in bytes.
        limit: usize,
    },
    /// JSON payload could not be parsed or violated the expected schema.
    InvalidJson(String),
    /// A URL failed strict HTTPS or GitHub host pinning.
    UntrustedUrl {
        /// Field name containing the rejected URL.
        field: &'static str,
        /// Rejected URL value.
        url: String,
    },
    /// A version string could not be normalized into a valid Debian version.
    InvalidVersion(String),
    /// No trusted SHA-256 digest was available for the `.deb` asset.
    MissingSha256 {
        /// Asset filename missing a verified digest.
        asset_name: String,
    },
    /// GitHub `asset.digest` and companion `SHA256SUMS` reported different hashes.
    DigestCrossCheckMismatch {
        /// Asset filename with conflicting digests.
        asset_name: String,
        /// Digest from GitHub's `asset.digest` field.
        github_digest: String,
        /// Digest parsed from the companion `SHA256SUMS` file.
        sha256sums_digest: String,
    },
    /// Downloaded `.deb` SHA-256 did not match the trusted expected digest.
    Sha256Mismatch {
        /// Asset filename whose downloaded bytes failed verification.
        asset_name: String,
        /// Trusted expected 64-char hex SHA-256.
        expected: String,
        /// Actual computed 64-char hex SHA-256.
        actual: String,
    },
    /// Asset filename did not match the safe `debian-update_*_amd64.deb` policy.
    InvalidAssetName(String),
    /// Staging or cache path was invalid, non-absolute, or a symbolic link.
    InvalidPath(String),
    /// Filesystem I/O error.
    Io(String),
}

impl fmt::Display for SelfUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpawnFailed(msg) => write!(f, "failed to run {CURL_BIN}: {msg}"),
            Self::TimedOut => write!(f, "{CURL_BIN} timed out while checking DebianUpdate release"),
            Self::CurlFailed { code, stderr } => {
                if stderr.is_empty() {
                    write!(f, "{CURL_BIN} failed (exit code: {code:?})")
                } else {
                    write!(f, "{CURL_BIN} failed (exit code: {code:?}): {stderr}")
                }
            }
            Self::ResponseTooLarge { bytes, limit } => {
                write!(
                    f,
                    "GitHub response exceeded size limit ({bytes} bytes > {limit} bytes)"
                )
            }
            Self::InvalidJson(msg) => write!(f, "invalid GitHub release JSON: {msg}"),
            Self::UntrustedUrl { field, url } => {
                write!(f, "untrusted URL in '{field}': {url}")
            }
            Self::InvalidVersion(ver) => write!(f, "invalid release version '{ver}'"),
            Self::MissingSha256 { asset_name } => {
                write!(
                    f,
                    "refusing release asset '{asset_name}': no trusted SHA-256 digest available"
                )
            }
            Self::DigestCrossCheckMismatch {
                asset_name,
                github_digest,
                sha256sums_digest,
            } => write!(
                f,
                "SHA-256 cross-check mismatch for '{asset_name}' (GitHub digest {github_digest} != SHA256SUMS {sha256sums_digest})"
            ),
            Self::Sha256Mismatch {
                asset_name,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch for downloaded '{asset_name}' (expected {expected}, got {actual})"
            ),
            Self::InvalidAssetName(name) => {
                write!(f, "invalid DebianUpdate .deb asset name '{name}'")
            }
            Self::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SelfUpdateError {}

// ---------------------------------------------------------------------------
// Version normalization & comparison
// ---------------------------------------------------------------------------

/// Strips a single leading `v`/`V` prefix when followed by an ASCII digit.
fn strip_leading_v(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        && rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
    {
        return rest;
    }
    trimmed
}

/// Returns `true` when `suffix` begins with a recognized prerelease keyword (`alpha`, `beta`,
/// `rc`, `pre`, `dev`, `preview`, case-insensitively) followed by end-of-string or a
/// non-alphabetic separator/digit.
fn starts_with_prerelease_keyword(suffix: &str) -> bool {
    let lower = suffix.to_ascii_lowercase();
    for kw in ["preview", "alpha", "beta", "pre", "dev", "rc"] {
        if let Some(after) = lower.strip_prefix(kw) {
            if after.is_empty()
                || after
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'~'))
            {
                return true;
            }
        }
    }
    false
}

/// Normalizes a GitHub release tag or Debian version string for [`debver::compare`].
///
/// Examples:
/// * `"v26.12.2"` -> `Some("26.12.2")`
/// * `"v26.12.2-beta"` -> `Some("26.12.2~beta")`
/// * `"v26.12.2-beta.1"` -> `Some("26.12.2~beta.1")`
/// * `"v26.12.2-rc1"` -> `Some("26.12.2~rc1")`
/// * `"v26.12.2-1"` -> `Some("26.12.2-1")` (Debian revision sorts after `26.12.2`)
/// * `"26.12.2~beta1"` -> `Some("26.12.2~beta1")`
pub fn normalize_release_version(raw: &str) -> Option<String> {
    let bare = strip_leading_v(raw);
    if bare.is_empty()
        || bare
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return None;
    }
    if !bare.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }

    // Convert a hyphen before a prerelease identifier (`-beta`, `-rc1`, `-alpha.2`, etc.) into
    // Debian's `~` so prereleases sort strictly before the corresponding final release while
    // keeping numeric Debian revisions (`-1`, `-2`) intact.
    let mut normalized = bare.to_owned();
    if let Some(dash_idx) = bare.find('-') {
        let after_dash = &bare[dash_idx + 1..];
        if starts_with_prerelease_keyword(after_dash) {
            let mut out = String::with_capacity(bare.len());
            out.push_str(&bare[..dash_idx]);
            out.push('~');
            out.push_str(&after_dash.to_ascii_lowercase());
            normalized = out;
        }
    }

    debver::DebVersion::parse(&normalized)?;
    Some(normalized)
}

/// Compares two release version/tag strings using [`normalize_release_version`] and
/// [`debver::compare`].
pub fn compare_release_versions(a: &str, b: &str) -> Option<Ordering> {
    let na = normalize_release_version(a)?;
    let nb = normalize_release_version(b)?;
    debver::compare(&na, &nb)
}

/// Returns `true` when `candidate` is strictly newer than `current` according to Debian version
/// order.
pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    compare_release_versions(candidate, current) == Some(Ordering::Greater)
}

// ---------------------------------------------------------------------------
// URL, asset name, and SHA-256 validation
// ---------------------------------------------------------------------------

/// Validates that `url` is a clean HTTPS URL pinned strictly to [`ALLOWED_GITHUB_HOSTS`].
pub fn validate_github_https_url(field: &'static str, url: &str) -> Result<(), SelfUpdateError> {
    let err = || SelfUpdateError::UntrustedUrl {
        field,
        url: url.to_owned(),
    };

    if url.is_empty() || url.trim() != url {
        return Err(err());
    }
    if url
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'\'' || b == b'"')
    {
        return Err(err());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(err());
    };
    let Some(slash_idx) = rest.find('/') else {
        return Err(err());
    };
    let authority = &rest[..slash_idx];
    let path_and_query = &rest[slash_idx..];

    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return Err(err());
    }
    if !ALLOWED_GITHUB_HOSTS
        .iter()
        .any(|allowed| authority.eq_ignore_ascii_case(allowed))
    {
        return Err(err());
    }

    let path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_query);
    if path.len() <= 1 || path.split('/').any(|seg| seg == "..") {
        return Err(err());
    }

    Ok(())
}

/// Validates that `name` is a safe `debian-update_*_amd64.deb` release asset filename.
pub fn is_valid_deb_asset_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 180
        || name.trim() != name
        || name.starts_with('-')
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        return false;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'~'))
    {
        return false;
    }
    let Some(inner) = name
        .strip_prefix("debian-update_")
        .and_then(|s| s.strip_suffix("_amd64.deb"))
    else {
        return false;
    };
    !inner.is_empty()
}

/// Normalizes and validates a 64-character hexadecimal SHA-256 digest string.
pub fn parse_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Parses GitHub's `asset.digest` field (`"sha256:<64 hex>"`).
///
/// Returns `Ok(None)` when absent or null, `Ok(Some(hex))` for a valid `sha256:` digest, and
/// `Err` if a non-null digest is malformed or uses an unsupported format.
fn parse_github_asset_digest(
    val: Option<&serde_json::Value>,
    asset_name: &str,
) -> Result<Option<String>, SelfUpdateError> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let Some(hex_part) = trimmed.strip_prefix("sha256:") else {
                return Err(SelfUpdateError::InvalidJson(format!(
                    "unsupported digest format for '{asset_name}': '{trimmed}'"
                )));
            };
            parse_sha256_hex(hex_part).map(Some).ok_or_else(|| {
                SelfUpdateError::InvalidJson(format!(
                    "malformed sha256 digest for '{asset_name}': '{trimmed}'"
                ))
            })
        }
        Some(_) => Err(SelfUpdateError::InvalidJson(format!(
            "asset.digest for '{asset_name}' must be a string or null"
        ))),
    }
}

/// Parses a `SHA256SUMS` file and extracts the lowercase 64-char hex digest for `asset_name`.
///
/// Accepts standard GNU `sha256sum` lines (`<hex>  <file>`, `<hex> *<file>`, `<hex> ./<file>`).
/// Fails closed if `SHA256SUMS` contains conflicting hashes for the same `asset_name`.
pub fn parse_sha256sums(contents: &str, asset_name: &str) -> Result<Option<String>, SelfUpdateError> {
    if contents.len() > MAX_SHA256SUMS_BYTES {
        return Err(SelfUpdateError::ResponseTooLarge {
            bytes: contents.len(),
            limit: MAX_SHA256SUMS_BYTES,
        });
    }
    if !is_valid_deb_asset_name(asset_name) {
        return Err(SelfUpdateError::InvalidAssetName(asset_name.to_owned()));
    }

    let mut matched: Option<String> = None;
    for raw_line in contents.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let Some(hash_token) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let Some(hex) = parse_sha256_hex(hash_token) else {
            continue;
        };
        let file_token = rest.trim_start();
        let file_token = file_token.strip_prefix('*').unwrap_or(file_token);
        let file_token = file_token.strip_prefix("./").unwrap_or(file_token);
        // Match exact filename or basename of a path listed inside SHA256SUMS.
        let file_name = file_token.rsplit('/').next().unwrap_or(file_token);
        if file_name == asset_name {
            if let Some(prev) = &matched
                && prev != &hex
            {
                return Err(SelfUpdateError::InvalidJson(format!(
                    "conflicting SHA256SUMS entries for '{asset_name}'"
                )));
            }
            matched = Some(hex);
        }
    }

    Ok(matched)
}

// ---------------------------------------------------------------------------
// Curl command builders & GitHub Releases fetching
// ---------------------------------------------------------------------------

/// Builds the bounded HTTPS `/usr/bin/curl` command for querying [`RELEASES_API_URL`].
pub fn build_releases_api_curl_cmd() -> Cmd {
    Cmd::parsed(CURL_BIN)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            &MAX_RELEASES_JSON_BYTES.to_string(),
            "--connect-timeout",
            "5",
            "--max-time",
            &API_TIMEOUT.as_secs().to_string(),
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: debian-update",
            "--",
            RELEASES_API_URL,
        ])
        .timeout(API_TIMEOUT.saturating_add(Duration::from_secs(5)))
}

/// Builds a bounded HTTPS `/usr/bin/curl` command for fetching a release `SHA256SUMS` asset.
pub fn build_sha256sums_curl_cmd(url: &str) -> Result<Cmd, SelfUpdateError> {
    validate_github_https_url("sha256sums_url", url)?;
    Ok(Cmd::parsed(CURL_BIN)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            &MAX_SHA256SUMS_BYTES.to_string(),
            "--connect-timeout",
            "5",
            "--max-time",
            &API_TIMEOUT.as_secs().to_string(),
            "-H",
            "User-Agent: debian-update",
            "--",
            url,
        ])
        .timeout(API_TIMEOUT.saturating_add(Duration::from_secs(5))))
}

/// Builds a bounded HTTPS `/usr/bin/curl` command for downloading a verified `.deb` asset to disk.
pub fn build_deb_download_curl_cmd(url: &str, dest_path: &Path) -> Result<Cmd, SelfUpdateError> {
    validate_github_https_url("deb_download_url", url)?;
    let dest_str = validate_safe_file_path(dest_path)?;
    Ok(Cmd::parsed(CURL_BIN)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            &MAX_DEB_BYTES.to_string(),
            "--connect-timeout",
            "15",
            "--max-time",
            &DOWNLOAD_TIMEOUT.as_secs().to_string(),
            "-H",
            "User-Agent: debian-update",
            "--output",
            dest_str,
            "--",
            url,
        ])
        .timeout(DOWNLOAD_TIMEOUT.saturating_add(Duration::from_secs(10))))
}

fn run_curl_utf8(
    runner: &dyn CommandRunner,
    cmd: &Cmd,
    max_bytes: usize,
) -> Result<String, SelfUpdateError> {
    let out = runner
        .run(cmd)
        .map_err(|e| SelfUpdateError::SpawnFailed(e.to_string()))?;
    if out.timed_out {
        return Err(SelfUpdateError::TimedOut);
    }
    if !out.success() {
        return Err(SelfUpdateError::CurlFailed {
            code: out.code,
            stderr: out.stderr_text().trim().to_owned(),
        });
    }
    if out.stdout.len() > max_bytes {
        return Err(SelfUpdateError::ResponseTooLarge {
            bytes: out.stdout.len(),
            limit: max_bytes,
        });
    }
    String::from_utf8(out.stdout)
        .map_err(|e| SelfUpdateError::InvalidJson(format!("non-UTF-8 response: {e}")))
}

struct CandidateRelease {
    tag_name: String,
    version: String,
    display_version: String,
    prerelease: bool,
    html_url: String,
    published_at: Option<String>,
    deb_asset_name: String,
    deb_download_url: String,
    github_digest: Option<String>,
    sha256sums_url: Option<String>,
}

fn is_sha256sums_asset_name(name: &str) -> bool {
    matches!(name, "SHA256SUMS" | "SHA256SUMS.txt")
}

/// Parses the GitHub `/releases?per_page=10` JSON payload and selects the newest non-draft release
/// strictly newer than `current_version` that contains a valid `debian-update_*_amd64.deb` asset.
fn select_newest_candidate_from_json(
    json: &str,
    current_version: &str,
) -> Result<Option<CandidateRelease>, SelfUpdateError> {
    if json.len() > MAX_RELEASES_JSON_BYTES {
        return Err(SelfUpdateError::ResponseTooLarge {
            bytes: json.len(),
            limit: MAX_RELEASES_JSON_BYTES,
        });
    }
    let current_norm = normalize_release_version(current_version)
        .ok_or_else(|| SelfUpdateError::InvalidVersion(current_version.to_owned()))?;

    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| SelfUpdateError::InvalidJson(e.to_string()))?;
    let Some(releases) = value.as_array() else {
        return Err(SelfUpdateError::InvalidJson(
            "top-level GitHub releases response must be a JSON array".to_owned(),
        ));
    };

    let mut best: Option<CandidateRelease> = None;

    for item in releases {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj
            .get("draft")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let Some(tag_name) = obj.get("tag_name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(version) = normalize_release_version(tag_name) else {
            continue;
        };
        if debver::compare(&version, &current_norm) != Some(Ordering::Greater) {
            continue;
        }

        let Some(assets) = obj.get("assets").and_then(serde_json::Value::as_array) else {
            continue;
        };

        let mut matched_deb: Option<(String, String, Option<String>)> = None;
        let mut sha256sums_url: Option<String> = None;

        for asset in assets {
            let Some(aobj) = asset.as_object() else {
                continue;
            };
            let Some(name) = aobj.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(dl_url) = aobj
                .get("browser_download_url")
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };

            if is_valid_deb_asset_name(name) && matched_deb.is_none() {
                validate_github_https_url("browser_download_url", dl_url)?;
                let digest = parse_github_asset_digest(aobj.get("digest"), name)?;
                matched_deb = Some((name.to_owned(), dl_url.to_owned(), digest));
            } else if is_sha256sums_asset_name(name) && sha256sums_url.is_none() {
                validate_github_https_url("sha256sums_url", dl_url)?;
                sha256sums_url = Some(dl_url.to_owned());
            }
        }

        let Some((deb_asset_name, deb_download_url, github_digest)) = matched_deb else {
            continue;
        };

        let html_url = obj
            .get("html_url")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                SelfUpdateError::InvalidJson(format!(
                    "release '{tag_name}' is missing 'html_url'"
                ))
            })?;
        validate_github_https_url("html_url", html_url)?;

        let prerelease = obj
            .get("prerelease")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let published_at = match obj.get("published_at") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            }
            Some(_) => None,
        };

        let candidate = CandidateRelease {
            tag_name: tag_name.to_owned(),
            version,
            display_version: strip_leading_v(tag_name).to_owned(),
            prerelease,
            html_url: html_url.to_owned(),
            published_at,
            deb_asset_name,
            deb_download_url,
            github_digest,
            sha256sums_url,
        };

        let is_better = match &best {
            None => true,
            Some(prev) => {
                debver::compare(&candidate.version, &prev.version) == Some(Ordering::Greater)
            }
        };
        if is_better {
            best = Some(candidate);
        }
    }

    Ok(best)
}

/// Queries GitHub Releases for `TuxOfValhalla/debian-update` and returns the newest verified
/// release strictly newer than [`CURRENT_VERSION`], or `Ok(None)` when already up to date.
pub fn fetch_latest_app_release(
    runner: &dyn CommandRunner,
) -> Result<Option<SelfUpdateRelease>, SelfUpdateError> {
    fetch_latest_app_release_for_version(runner, CURRENT_VERSION)
}

/// Like [`fetch_latest_app_release`], comparing against an explicit `current_version`.
pub fn fetch_latest_app_release_for_version(
    runner: &dyn CommandRunner,
    current_version: &str,
) -> Result<Option<SelfUpdateRelease>, SelfUpdateError> {
    let api_cmd = build_releases_api_curl_cmd();
    let json = run_curl_utf8(runner, &api_cmd, MAX_RELEASES_JSON_BYTES)?;
    let Some(cand) = select_newest_candidate_from_json(&json, current_version)? else {
        return Ok(None);
    };

    // Resolve and cross-verify the trusted SHA-256 digest (fail closed on missing or mismatch).
    let sums_digest = if let Some(sums_url) = &cand.sha256sums_url {
        let sums_cmd = build_sha256sums_curl_cmd(sums_url)?;
        let sums_text = run_curl_utf8(runner, &sums_cmd, MAX_SHA256SUMS_BYTES)?;
        parse_sha256sums(&sums_text, &cand.deb_asset_name)?
    } else {
        None
    };

    let trusted_sha256 = match (cand.github_digest, sums_digest) {
        (Some(gh), Some(sums)) => {
            if gh != sums {
                return Err(SelfUpdateError::DigestCrossCheckMismatch {
                    asset_name: cand.deb_asset_name,
                    github_digest: gh,
                    sha256sums_digest: sums,
                });
            }
            gh
        }
        (Some(gh), None) => gh,
        (None, Some(sums)) => sums,
        (None, None) => {
            return Err(SelfUpdateError::MissingSha256 {
                asset_name: cand.deb_asset_name,
            });
        }
    };

    Ok(Some(SelfUpdateRelease {
        tag_name: cand.tag_name,
        version: cand.version,
        display_version: cand.display_version,
        prerelease: cand.prerelease,
        html_url: cand.html_url,
        published_at: cand.published_at,
        deb_asset_name: cand.deb_asset_name,
        deb_download_url: cand.deb_download_url,
        sha256: trusted_sha256,
    }))
}

// ---------------------------------------------------------------------------
// Passive TTL cache (`$XDG_CACHE_HOME/debian-update/app_update.json`)
// ---------------------------------------------------------------------------

/// Resolves the default passive cache file path (`$XDG_CACHE_HOME/debian-update/app_update.json`
/// or `$HOME/.cache/debian-update/app_update.json`).
pub fn default_cache_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Some(p.join("debian-update").join(CACHE_FILE_NAME));
        }
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    let p = PathBuf::from(home);
    p.is_absolute()
        .then(|| p.join(".cache").join("debian-update").join(CACHE_FILE_NAME))
}

fn system_time_to_unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Loads a cached self-update check if it exists, is a regular non-symlink file within
/// [`MAX_CACHE_JSON_BYTES`], matches `current_version`, passes all security invariants, and is
/// younger than `ttl` relative to `now`.
pub fn load_cached_check(
    cache_path: &Path,
    current_version: &str,
    now: SystemTime,
    ttl: Duration,
) -> Option<CachedSelfUpdateCheck> {
    if let Some(parent) = cache_path.parent() {
        let parent_meta = fs::symlink_metadata(parent).ok()?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return None;
        }
    }

    let meta = fs::symlink_metadata(cache_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CACHE_JSON_BYTES {
        return None;
    }

    let file = File::open(cache_path).ok()?;
    let mut raw = String::new();
    file.take(MAX_CACHE_JSON_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_CACHE_JSON_BYTES {
        return None;
    }

    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let obj = val.as_object()?;
    let checked_at_unix = obj.get("checked_at_unix")?.as_u64()?;
    let cached_ver = obj.get("current_version")?.as_str()?;
    if cached_ver != current_version {
        return None;
    }

    let now_unix = system_time_to_unix(now);
    let age_secs = now_unix.checked_sub(checked_at_unix)?;
    if age_secs >= ttl.as_secs() {
        return None;
    }

    let available = match obj.get("available") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Object(rel_obj)) => {
            let tag_name = rel_obj.get("tag_name")?.as_str()?.to_owned();
            let version = rel_obj.get("version")?.as_str()?.to_owned();
            let display_version = rel_obj.get("display_version")?.as_str()?.to_owned();
            let prerelease = rel_obj.get("prerelease")?.as_bool()?;
            let html_url = rel_obj.get("html_url")?.as_str()?.to_owned();
            let published_at = match rel_obj.get("published_at") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.clone()),
                Some(_) => return None,
            };
            let deb_asset_name = rel_obj.get("deb_asset_name")?.as_str()?.to_owned();
            let deb_download_url = rel_obj.get("deb_download_url")?.as_str()?.to_owned();
            let sha256_raw = rel_obj.get("sha256")?.as_str()?;

            // Fail-closed re-validation of cached release fields.
            let sha256 = parse_sha256_hex(sha256_raw)?;
            if !is_valid_deb_asset_name(&deb_asset_name) {
                return None;
            }
            validate_github_https_url("html_url", &html_url).ok()?;
            validate_github_https_url("deb_download_url", &deb_download_url).ok()?;
            if !is_newer_version(&version, current_version) {
                return None;
            }

            Some(SelfUpdateRelease {
                tag_name,
                version,
                display_version,
                prerelease,
                html_url,
                published_at,
                deb_asset_name,
                deb_download_url,
                sha256,
            })
        }
        Some(_) => return None,
    };

    Some(CachedSelfUpdateCheck {
        checked_at_unix,
        current_version: cached_ver.to_owned(),
        available,
    })
}

/// Atomically writes `check` to `cache_path` with mode `0600` inside a symlink-checked `0700`
/// directory.
pub fn save_cached_check(
    cache_path: &Path,
    check: &CachedSelfUpdateCheck,
) -> Result<(), SelfUpdateError> {
    let parent = cache_path.parent().ok_or_else(|| {
        SelfUpdateError::InvalidPath(format!("cache path has no parent: {}", cache_path.display()))
    })?;
    ensure_safe_dir(parent, CACHE_DIR_MODE)?;

    if let Ok(meta) = fs::symlink_metadata(cache_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(SelfUpdateError::InvalidPath(format!(
            "refusing non-regular or symlink cache file {}",
            cache_path.display()
        )));
    }

    let available_json = match &check.available {
        None => serde_json::Value::Null,
        Some(rel) => serde_json::json!({
            "tag_name": rel.tag_name,
            "version": rel.version,
            "display_version": rel.display_version,
            "prerelease": rel.prerelease,
            "html_url": rel.html_url,
            "published_at": rel.published_at,
            "deb_asset_name": rel.deb_asset_name,
            "deb_download_url": rel.deb_download_url,
            "sha256": rel.sha256,
        }),
    };

    let payload = serde_json::json!({
        "schema_version": 1,
        "checked_at_unix": check.checked_at_unix,
        "current_version": check.current_version,
        "available": available_json,
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| SelfUpdateError::Io(format!("failed to serialize cache JSON: {e}")))?;

    let base = cache_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SelfUpdateError::InvalidPath("cache path has no UTF-8 filename".to_owned()))?;
    let (tmp_path, mut file) = create_temp_file_0600(parent, base)?;
    let write_res = (|| -> io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(CACHE_FILE_MODE))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, cache_path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SelfUpdateError::Io(err.to_string()));
    }
    Ok(())
}

/// Checks for a newer DebianUpdate release using the passive 6-hour cache when `force == false`.
pub fn check_for_self_update_cached(
    runner: &dyn CommandRunner,
    cache_path: Option<&Path>,
    current_version: &str,
    force: bool,
    now: SystemTime,
    ttl: Duration,
) -> Result<Option<SelfUpdateRelease>, SelfUpdateError> {
    if !force
        && let Some(path) = cache_path
        && let Some(cached) = load_cached_check(path, current_version, now, ttl)
    {
        return Ok(cached.available);
    }

    let available = fetch_latest_app_release_for_version(runner, current_version)?;
    if let Some(path) = cache_path {
        let entry = CachedSelfUpdateCheck {
            checked_at_unix: system_time_to_unix(now),
            current_version: current_version.to_owned(),
            available: available.clone(),
        };
        // Cache persistence is best-effort: never fail the check if the cache dir is read-only.
        let _ = save_cached_check(path, &entry);
    }
    Ok(available)
}

// ---------------------------------------------------------------------------
// Unprivileged `.deb` download & SHA-256 verification staging
// ---------------------------------------------------------------------------

fn validate_safe_file_path(path: &Path) -> Result<&str, SelfUpdateError> {
    if !path.is_absolute() {
        return Err(SelfUpdateError::InvalidPath(format!(
            "path must be absolute: {}",
            path.display()
        )));
    }
    let s = path.to_str().ok_or_else(|| {
        SelfUpdateError::InvalidPath(format!("non-UTF-8 path: {}", path.display()))
    })?;
    if s.is_empty()
        || s.starts_with('-')
        || s.bytes().any(|b| b < 0x20 || b == 0x7f)
        || path.components().any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(SelfUpdateError::InvalidPath(format!(
            "unsafe path characters or traversal: {}",
            path.display()
        )));
    }
    Ok(s)
}

fn ensure_safe_dir(dir: &Path, mode: u32) -> Result<(), SelfUpdateError> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => Err(SelfUpdateError::InvalidPath(format!(
            "directory {} is a symbolic link",
            dir.display()
        ))),
        Ok(m) if !m.is_dir() => Err(SelfUpdateError::InvalidPath(format!(
            "{} is not a directory",
            dir.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(mode)
                .create(dir)
                .map_err(|err| SelfUpdateError::Io(err.to_string()))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(mode))
                .map_err(|err| SelfUpdateError::Io(err.to_string()))
        }
        Err(e) => Err(SelfUpdateError::Io(e.to_string())),
    }
}

fn create_temp_file_0600(dir: &Path, base: &str) -> Result<(PathBuf, File), SelfUpdateError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let candidate = dir.join(format!(".{base}.tmp.{pid}.{nanos}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(CACHE_FILE_MODE)
            .open(&candidate)
        {
            Ok(f) => return Ok((candidate, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SelfUpdateError::Io(e.to_string())),
        }
    }
    Err(SelfUpdateError::Io(
        "could not allocate unique temporary cache file".to_owned(),
    ))
}

/// Downloads `release`'s `.deb` asset unprivileged via `/usr/bin/curl` into `staging_dir`,
/// verifies it is a non-symlink regular file within [`MAX_DEB_BYTES`], computes and checks its
/// SHA-256 against `release.sha256`, sets mode `0644`, and returns `(deb_path, sha256_hex)` ready
/// for [`crate::helper::HelperRequest::InstallLocalDeb`].
pub fn stage_verified_self_update_deb(
    runner: &dyn CommandRunner,
    release: &SelfUpdateRelease,
    staging_dir: &Path,
) -> Result<(PathBuf, String), SelfUpdateError> {
    if !staging_dir.is_absolute() {
        return Err(SelfUpdateError::InvalidPath(format!(
            "staging_dir must be absolute: {}",
            staging_dir.display()
        )));
    }
    let dir_meta = fs::symlink_metadata(staging_dir).map_err(|e| {
        SelfUpdateError::InvalidPath(format!(
            "staging_dir {} is not accessible: {e}",
            staging_dir.display()
        ))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(SelfUpdateError::InvalidPath(format!(
            "staging_dir {} must be a real directory (not a symlink)",
            staging_dir.display()
        )));
    }

    if !is_valid_deb_asset_name(&release.deb_asset_name) {
        return Err(SelfUpdateError::InvalidAssetName(
            release.deb_asset_name.clone(),
        ));
    }
    validate_github_https_url("deb_download_url", &release.deb_download_url)?;
    let expected_sha256 = parse_sha256_hex(&release.sha256).ok_or_else(|| {
        SelfUpdateError::MissingSha256 {
            asset_name: release.deb_asset_name.clone(),
        }
    })?;

    let deb_path = staging_dir.join(&release.deb_asset_name);
    if let Ok(existing) = fs::symlink_metadata(&deb_path)
        && existing.file_type().is_symlink()
    {
        return Err(SelfUpdateError::InvalidPath(format!(
            "refusing symlink at destination {}",
            deb_path.display()
        )));
    }

    let dl_cmd = build_deb_download_curl_cmd(&release.deb_download_url, &deb_path)?;
    let out = runner
        .run(&dl_cmd)
        .map_err(|e| SelfUpdateError::SpawnFailed(e.to_string()))?;
    if out.timed_out {
        let _ = fs::remove_file(&deb_path);
        return Err(SelfUpdateError::TimedOut);
    }
    if !out.success() {
        let _ = fs::remove_file(&deb_path);
        return Err(SelfUpdateError::CurlFailed {
            code: out.code,
            stderr: out.stderr_text().trim().to_owned(),
        });
    }

    let file_meta = fs::symlink_metadata(&deb_path).map_err(|e| {
        SelfUpdateError::Io(format!(
            "downloaded .deb {} is missing: {e}",
            deb_path.display()
        ))
    })?;
    if file_meta.file_type().is_symlink() || !file_meta.is_file() {
        return Err(SelfUpdateError::InvalidPath(format!(
            "refusing non-regular or symlink .deb at {}",
            deb_path.display()
        )));
    }
    if file_meta.len() == 0 {
        let _ = fs::remove_file(&deb_path);
        return Err(SelfUpdateError::Io(format!(
            "downloaded .deb {} is empty",
            release.deb_asset_name
        )));
    }
    if file_meta.len() > MAX_DEB_BYTES {
        let _ = fs::remove_file(&deb_path);
        return Err(SelfUpdateError::ResponseTooLarge {
            bytes: file_meta.len() as usize,
            limit: MAX_DEB_BYTES as usize,
        });
    }

    let (actual_sha256, _) = debbuild::sha256_file(&deb_path, MAX_DEB_BYTES).map_err(|e| {
        let _ = fs::remove_file(&deb_path);
        SelfUpdateError::Io(format!("failed to hash staged .deb: {e}"))
    })?;

    if actual_sha256 != expected_sha256 {
        let _ = fs::remove_file(&deb_path);
        return Err(SelfUpdateError::Sha256Mismatch {
            asset_name: release.deb_asset_name.clone(),
            expected: expected_sha256,
            actual: actual_sha256,
        });
    }

    fs::set_permissions(&deb_path, fs::Permissions::from_mode(STAGED_DEB_MODE))
        .map_err(|e| SelfUpdateError::Io(format!("failed to set mode 0644 on staged .deb: {e}")))?;

    Ok((deb_path, actual_sha256))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use std::collections::VecDeque;
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;

    fn ok_output(stdout: impl AsRef<[u8]>) -> Output {
        Output {
            code: Some(0),
            stdout: stdout.as_ref().to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        }
    }

    struct QueuedCurlRunner {
        replies: Mutex<VecDeque<io::Result<Output>>>,
        seen: Mutex<Vec<Vec<String>>>,
    }

    impl QueuedCurlRunner {
        fn new(outputs: Vec<Output>) -> Self {
            Self {
                replies: Mutex::new(outputs.into_iter().map(Ok).collect()),
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for QueuedCurlRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            assert_eq!(cmd.program, CURL_BIN, "must invoke absolute curl path");
            assert!(
                cmd.args.windows(2).any(|w| w == ["--proto", "=https"]),
                "must enforce HTTPS-only curl args: {:?}",
                cmd.args
            );
            self.seen.lock().expect("lock").push(cmd.args.clone());
            self.replies
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or_else(|| panic!("unexpected extra command: {:?}", cmd.args))
        }
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "du-self-update-test-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    /// Runner stub that writes preconfigured bytes to curl's `--output` path.
    struct DownloadWritingRunner {
        payload: Vec<u8>,
        seen_cmds: Mutex<Vec<Vec<String>>>,
    }

    impl DownloadWritingRunner {
        fn new(payload: Vec<u8>) -> Self {
            Self {
                payload,
                seen_cmds: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for DownloadWritingRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            self.seen_cmds.lock().expect("lock").push(cmd.args.clone());
            if let Some(idx) = cmd.args.iter().position(|a| a == "--output")
                && let Some(dest) = cmd.args.get(idx + 1)
            {
                fs::write(dest, &self.payload)?;
            }
            Ok(ok_output(""))
        }
    }

    #[test]
    fn normalizes_and_compares_stable_beta_and_revision_versions() {
        assert_eq!(
            normalize_release_version("v26.12.2"),
            Some("26.12.2".to_owned())
        );
        assert_eq!(
            normalize_release_version("v26.12.2-beta"),
            Some("26.12.2~beta".to_owned())
        );
        assert_eq!(
            normalize_release_version("v26.12.2-beta.1"),
            Some("26.12.2~beta.1".to_owned())
        );
        assert_eq!(
            normalize_release_version("v26.12.2-rc1"),
            Some("26.12.2~rc1".to_owned())
        );
        assert_eq!(
            normalize_release_version("v26.12.2-1"),
            Some("26.12.2-1".to_owned())
        );

        // Beta of next version is newer than current stable.
        assert!(is_newer_version("v26.12.2-beta", "26.12.1"));
        // Final release is newer than beta of the same version.
        assert!(is_newer_version("v26.12.2", "26.12.2-beta"));
        // Beta of current version is NOT newer than current stable.
        assert!(!is_newer_version("v26.12.1-beta", "26.12.1"));
        // Same version is NOT newer.
        assert!(!is_newer_version("v26.12.1", "26.12.1"));
        // Debian revision -1 is newer than bare upstream version.
        assert!(is_newer_version("v26.12.1-1", "26.12.1"));
        assert!(is_newer_version("v26.12.2-beta.2", "v26.12.2-beta.1"));
        // Rejects invalid version strings.
        assert_eq!(normalize_release_version("not-a-version"), None);
        assert_eq!(normalize_release_version(""), None);
    }

    #[test]
    fn skips_drafts_and_selects_newest_prerelease_with_github_digest() {
        let sha = "a".repeat(64);
        let releases_json = serde_json::json!([
            {
                "tag_name": "v26.12.9",
                "draft": true,
                "prerelease": false,
                "html_url": "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.9",
                "assets": [
                    {
                        "name": "debian-update_26.12.9_amd64.deb",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.9/debian-update_26.12.9_amd64.deb",
                        "digest": format!("sha256:{sha}")
                    }
                ]
            },
            {
                "tag_name": "v26.12.2-beta",
                "draft": false,
                "prerelease": true,
                "html_url": "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2-beta",
                "published_at": "2026-12-06T12:00:00Z",
                "assets": [
                    {
                        "name": "debian-update_26.12.2~beta_amd64.deb",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2-beta/debian-update_26.12.2~beta_amd64.deb",
                        "digest": format!("sha256:{sha}")
                    }
                ]
            },
            {
                "tag_name": "v26.12.1",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.1",
                "assets": []
            }
        ])
        .to_string();

        let runner = QueuedCurlRunner::new(vec![ok_output(releases_json)]);

        let rel = fetch_latest_app_release_for_version(&runner, "26.12.1")
            .expect("fetch succeeds")
            .expect("newer prerelease selected");
        assert_eq!(rel.tag_name, "v26.12.2-beta");
        assert_eq!(rel.version, "26.12.2~beta");
        assert_eq!(rel.display_version, "26.12.2-beta");
        assert!(rel.prerelease);
        assert_eq!(rel.deb_asset_name, "debian-update_26.12.2~beta_amd64.deb");
        assert_eq!(rel.sha256, sha);
    }

    #[test]
    fn parses_sha256sums_and_cross_verifies_with_github_digest() {
        let sha = "0123456789abcdef".repeat(4);
        let sums = format!(
            "# release checksums\n\
             ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  other_1.0_amd64.deb\n\
             {sha}  ./debian-update_26.12.2_amd64.deb\n"
        );
        assert_eq!(
            parse_sha256sums(&sums, "debian-update_26.12.2_amd64.deb").expect("parse"),
            Some(sha.clone())
        );

        let releases_json = serde_json::json!([
            {
                "tag_name": "v26.12.2",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2",
                "assets": [
                    {
                        "name": "debian-update_26.12.2_amd64.deb",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/debian-update_26.12.2_amd64.deb",
                        "digest": format!("sha256:{}", sha.to_ascii_uppercase())
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/SHA256SUMS"
                    }
                ]
            }
        ])
        .to_string();

        let runner = QueuedCurlRunner::new(vec![ok_output(releases_json), ok_output(sums)]);

        let rel = fetch_latest_app_release_for_version(&runner, "26.12.1")
            .expect("cross-verified fetch")
            .expect("release");
        assert_eq!(rel.sha256, sha);
        assert!(!rel.prerelease);
    }

    #[test]
    fn falls_back_to_sha256sums_when_github_digest_absent() {
        let sha = "b".repeat(64);
        let sums = format!("{sha} *debian-update_26.12.3_amd64.deb\r\n");
        let releases_json = serde_json::json!([
            {
                "tag_name": "v26.12.3",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.3",
                "assets": [
                    {
                        "name": "debian-update_26.12.3_amd64.deb",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.3/debian-update_26.12.3_amd64.deb"
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.3/SHA256SUMS"
                    }
                ]
            }
        ])
        .to_string();

        let runner = QueuedCurlRunner::new(vec![ok_output(releases_json), ok_output(sums)]);

        let rel = fetch_latest_app_release_for_version(&runner, "26.12.1")
            .expect("fetch via SHA256SUMS")
            .expect("release");
        assert_eq!(rel.sha256, sha);
    }

    #[test]
    fn fails_closed_on_digest_cross_check_mismatch() {
        let gh_sha = "a".repeat(64);
        let sums_sha = "b".repeat(64);
        let releases_json = serde_json::json!([
            {
                "tag_name": "v26.12.2",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2",
                "assets": [
                    {
                        "name": "debian-update_26.12.2_amd64.deb",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/debian-update_26.12.2_amd64.deb",
                        "digest": format!("sha256:{gh_sha}")
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/SHA256SUMS"
                    }
                ]
            }
        ])
        .to_string();

        let runner = QueuedCurlRunner::new(vec![
            ok_output(releases_json),
            ok_output(format!("{sums_sha}  debian-update_26.12.2_amd64.deb\n")),
        ]);

        let err = fetch_latest_app_release_for_version(&runner, "26.12.1")
            .expect_err("must refuse mismatch");
        assert_eq!(
            err,
            SelfUpdateError::DigestCrossCheckMismatch {
                asset_name: "debian-update_26.12.2_amd64.deb".to_owned(),
                github_digest: gh_sha,
                sha256sums_digest: sums_sha,
            }
        );
    }

    #[test]
    fn fails_closed_when_no_trusted_sha256_is_available() {
        let releases_json = serde_json::json!([
            {
                "tag_name": "v26.12.2",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2",
                "assets": [
                    {
                        "name": "debian-update_26.12.2_amd64.deb",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/debian-update_26.12.2_amd64.deb"
                    }
                ]
            }
        ])
        .to_string();

        let runner = QueuedCurlRunner::new(vec![ok_output(releases_json)]);

        let err = fetch_latest_app_release_for_version(&runner, "26.12.1")
            .expect_err("must refuse missing sha256");
        assert_eq!(
            err,
            SelfUpdateError::MissingSha256 {
                asset_name: "debian-update_26.12.2_amd64.deb".to_owned(),
            }
        );
    }

    #[test]
    fn returns_none_when_current_version_is_up_to_date() {
        let sha = "c".repeat(64);
        let releases_json = serde_json::json!([
            {
                "tag_name": "v26.12.1",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.1",
                "assets": [
                    {
                        "name": "debian-update_26.12.1_amd64.deb",
                        "browser_download_url": "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.1/debian-update_26.12.1_amd64.deb",
                        "digest": format!("sha256:{sha}")
                    }
                ]
            }
        ])
        .to_string();

        let runner = QueuedCurlRunner::new(vec![ok_output(releases_json)]);

        let res = fetch_latest_app_release_for_version(&runner, "26.12.1").expect("ok");
        assert_eq!(res, None);
    }

    #[test]
    fn ttl_cache_round_trip_expiration_version_invalidation_and_symlink_rejection() {
        let dir = temp_test_dir("cache");
        let cache_path = dir.join(CACHE_FILE_NAME);
        let base_time = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

        let release = SelfUpdateRelease {
            tag_name: "v26.12.2".to_owned(),
            version: "26.12.2".to_owned(),
            display_version: "26.12.2".to_owned(),
            prerelease: false,
            html_url: "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2"
                .to_owned(),
            published_at: Some("2026-12-06T10:00:00Z".to_owned()),
            deb_asset_name: "debian-update_26.12.2_amd64.deb".to_owned(),
            deb_download_url: "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/debian-update_26.12.2_amd64.deb".to_owned(),
            sha256: "d".repeat(64),
        };
        let entry = CachedSelfUpdateCheck {
            checked_at_unix: system_time_to_unix(base_time),
            current_version: "26.12.1".to_owned(),
            available: Some(release.clone()),
        };

        save_cached_check(&cache_path, &entry).expect("save cache");

        // Fresh within TTL (3 hours later).
        let loaded = load_cached_check(
            &cache_path,
            "26.12.1",
            base_time + Duration::from_secs(3 * 3600),
            CACHE_TTL,
        )
        .expect("cache hit");
        assert_eq!(loaded, entry);

        // Expired at TTL boundary (6 hours later).
        assert!(
            load_cached_check(&cache_path, "26.12.1", base_time + CACHE_TTL, CACHE_TTL).is_none(),
            "expired cache must be ignored"
        );

        // Invalidated when current_version changes (after upgrading to 26.12.2).
        assert!(
            load_cached_check(
                &cache_path,
                "26.12.2",
                base_time + Duration::from_secs(60),
                CACHE_TTL
            )
            .is_none(),
            "cache for older app version must be ignored"
        );

        // Cached check serves without invoking curl when force == false.
        let empty_runner = QueuedCurlRunner::new(Vec::new());
        let cached_rel = check_for_self_update_cached(
            &empty_runner,
            Some(&cache_path),
            "26.12.1",
            false,
            base_time + Duration::from_secs(60),
            CACHE_TTL,
        )
        .expect("cached check succeeds without network");
        assert_eq!(cached_rel, Some(release));

        // Symlink cache file is rejected.
        let link_path = dir.join("symlink_cache.json");
        symlink(&cache_path, &link_path).expect("create symlink");
        assert!(
            load_cached_check(
                &link_path,
                "26.12.1",
                base_time + Duration::from_secs(60),
                CACHE_TTL
            )
            .is_none(),
            "symlink cache file must be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stages_and_verifies_deb_and_refuses_hash_mismatch_or_symlink() {
        let dir = temp_test_dir("stage");
        let deb_bytes = b"!<arch>\ndebian-binary/  0           0     0     100644  4         `\n2.0\n".to_vec();
        let expected_sha = debbuild::sha256_bytes(&deb_bytes);

        let release = SelfUpdateRelease {
            tag_name: "v26.12.2".to_owned(),
            version: "26.12.2".to_owned(),
            display_version: "26.12.2".to_owned(),
            prerelease: false,
            html_url: "https://github.com/TuxOfValhalla/debian-update/releases/tag/v26.12.2"
                .to_owned(),
            published_at: None,
            deb_asset_name: "debian-update_26.12.2_amd64.deb".to_owned(),
            deb_download_url: "https://github.com/TuxOfValhalla/debian-update/releases/download/v26.12.2/debian-update_26.12.2_amd64.deb".to_owned(),
            sha256: expected_sha.clone(),
        };

        // 1. Valid download passes SHA-256 verification and sets mode 0644.
        let ok_runner = DownloadWritingRunner::new(deb_bytes.clone());
        let (path, sha) =
            stage_verified_self_update_deb(&ok_runner, &release, &dir).expect("stage succeeds");
        assert_eq!(path, dir.join("debian-update_26.12.2_amd64.deb"));
        assert_eq!(sha, expected_sha);
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        fs::remove_file(&path).expect("cleanup");

        // 2. Corrupted download fails closed and deletes the bad file.
        let bad_runner = DownloadWritingRunner::new(b"tampered-deb-bytes".to_vec());
        let err = stage_verified_self_update_deb(&bad_runner, &release, &dir)
            .expect_err("must reject sha256 mismatch");
        assert!(matches!(err, SelfUpdateError::Sha256Mismatch { .. }));
        assert!(!path.exists(), "mismatched .deb must be removed");

        // 3. Symlink staging dir is rejected.
        let symlink_dir = dir.join("symdir");
        symlink(&dir, &symlink_dir).expect("create symlink dir");
        let sym_err = stage_verified_self_update_deb(&ok_runner, &release, &symlink_dir)
            .expect_err("must reject symlink staging dir");
        assert!(matches!(sym_err, SelfUpdateError::InvalidPath(_)));

        let _ = fs::remove_dir_all(&dir);
    }
}
