//! Noctalia v5 release synchronization and Hyprland pairing assessment.
//!
//! Pure-Rust, read-only, and fail-closed:
//! * Parses Debian upstream versions (epochs, `v` prefixes, `+ds-1`/`-1~norse1` suffixes) into
//!   [`SemVerCore`].
//! * Evaluates Hyprland <-> Noctalia version compatibility via
//!   [`assess_hyprland_noctalia_pairing`] (zero FrankenDebian guarantees: Noctalia is built as a
//!   local Debian `.deb` matching the host Hyprland series).
//! * Parses GitHub `/releases/latest` JSON payloads via [`parse_github_latest_release_json`],
//!   enforcing `5.x` tag validation and `github.com`/`api.github.com` HTTPS host pinning.
//! * Fetches the latest Noctalia v5 release metadata via [`fetch_latest_noctalia_release`] using
//!   `/usr/bin/curl` through [`CommandRunner`].

use crate::distro::{DebianBase, DistroKind, DistroProfile};
use crate::runner::{Cmd, CommandRunner, SystemRunner};
use crate::shield::{AptSourcesDropinWrite, PermitKind, ShieldRefusal};
use std::fmt;
use std::time::Duration;

/// Default pinned Noctalia v5 release version (aligned with Hyprland 0.57.2).
pub const DEFAULT_NOCTALIA_VERSION: &str = "5.6.0";

/// Reference Debian Hyprland version paired with [`DEFAULT_NOCTALIA_VERSION`].
pub const DEFAULT_HYPRLAND_REFERENCE: &str = "0.57.2+ds-1";

/// GitHub REST API endpoint for the latest Noctalia release.
pub const NOCTALIA_RELEASES_API: &str =
    "https://api.github.com/repos/noctalia-dev/noctalia/releases/latest";

/// Absolute path to `curl` on Debian.
pub const CURL_BIN: &str = "/usr/bin/curl";

/// Maximum permitted byte size for the GitHub latest-release JSON payload (256 KiB).
pub const MAX_RELEASE_JSON_BYTES: usize = 262_144;

/// Minimum Noctalia v5 version required when paired with Hyprland >= 0.57.0 (or >= 0.55.0 on Trixie / >= 0.56.0 on Stonking / >= 0.53.0 on Resolute).
pub const MIN_NOCTALIA_FOR_HYPRLAND_057: SemVerCore = SemVerCore::new(5, 6, 0);

/// Minimum Hyprland version that requires Noctalia >= 5.6.0 on Debian Testing/Sid.
pub const HYPRLAND_057_THRESHOLD: SemVerCore = SemVerCore::new(0, 57, 0);

/// Minimum Hyprland version on Ubuntu 26.10 (`stonking` `universe`, `0.56.2+ds-1` Lua).
pub const HYPRLAND_056_LUA_THRESHOLD: SemVerCore = SemVerCore::new(0, 56, 0);

/// Minimum Hyprland version supporting native `hyprland.lua` on Debian 13 (`trixie-backports`, `0.55.2+ds-1~bpo13+1`).
pub const HYPRLAND_055_LUA_THRESHOLD: SemVerCore = SemVerCore::new(0, 55, 0);

/// Minimum Hyprland version on Ubuntu 26.04 LTS (`resolute` `universe`, `0.53.3+ds-4` pre-Lua `.conf`).
pub const HYPRLAND_053_CONF_THRESHOLD: SemVerCore = SemVerCore::new(0, 53, 0);

/// Official Noctalia APT package mirror hostname (`pkg.noctalia.dev`).
pub const NOCTALIA_PKG_HOST: &str = "pkg.noctalia.dev";

/// Official Noctalia APT repository base URL.
pub const NOCTALIA_APT_REPO_URL: &str = "https://pkg.noctalia.dev/apt";

/// Base URL for the official `pkg.noctalia.dev` flat `.deb` repository.
pub const PKG_NOCTALIA_BASE_URL: &str = "https://pkg.noctalia.dev/deb";

/// Isolated GPG keyring path for `pkg.noctalia.dev` (`nickh-archive-keyring.deb`).
pub const NOCTALIA_KEYRING_PATH: &str = "/usr/share/keyrings/noctalia-archive-keyring.gpg";

/// Upstream keyring package name for `pkg.noctalia.dev`.
pub const NOCTALIA_KEYRING_PACKAGE: &str = "nickh-archive-keyring";

/// Parsed `MAJOR.MINOR.PATCH` semantic version core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVerCore {
    /// Major version component.
    pub major: u32,
    /// Minor version component.
    pub minor: u32,
    /// Patch version component.
    pub patch: u32,
}

impl SemVerCore {
    /// Constructs a new [`SemVerCore`].
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for SemVerCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Parses a Debian package version or upstream tag into its numeric [`SemVerCore`].
///
/// Handles optional Debian epochs (`1:0.57.2+ds-1`), optional `v`/`V` tag prefixes (`v5.6.0`),
/// and Debian/upstream suffixes (`0.57.2+ds-1`, `5.6.0-1`, `5.6.0-1~norse1`).
pub fn parse_debian_upstream_version(raw: &str) -> Option<SemVerCore> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Strip optional Debian epoch (`<digits>:`).
    let without_epoch = match trimmed.split_once(':') {
        Some((epoch, rest)) => {
            if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            rest
        }
        None => trimmed,
    };

    // Strip optional leading `v`/`V` tag prefix.
    let without_v = without_epoch
        .strip_prefix('v')
        .or_else(|| without_epoch.strip_prefix('V'))
        .unwrap_or(without_epoch);

    // Strip Debian revision / dfsg / prerelease suffixes (`+`, `-`, `~`).
    let core = without_v.split(['+', '-', '~']).next().unwrap_or(without_v);

    parse_numeric_semver_core(core)
}

/// Parses a strict dot-separated numeric `MAJOR.MINOR` or `MAJOR.MINOR.PATCH` string.
fn parse_numeric_semver_core(core: &str) -> Option<SemVerCore> {
    if core.is_empty() {
        return None;
    }

    let mut parts = core.split('.');
    let major = parse_u32_digits(parts.next()?)?;
    let minor = parse_u32_digits(parts.next()?)?;
    let patch = match parts.next() {
        Some(seg) => parse_u32_digits(seg)?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }

    Some(SemVerCore::new(major, minor, patch))
}

fn parse_u32_digits(segment: &str) -> Option<u32> {
    if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    segment.parse::<u32>().ok()
}

/// Compatibility verdict between the installed Hyprland and Noctalia versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingVerdict {
    /// Installed Noctalia meets the Hyprland pairing baseline and is up to date.
    Aligned,
    /// Installed Noctalia should be installed or updated to the target/latest v5 release.
    UpdateRecommended,
    /// Installed Noctalia lags behind the minimum v5.6.0 baseline required for Hyprland >= 0.57.
    MinorSkewWarn,
    /// Installed Noctalia is outside the supported v5 series or has an unparseable version.
    MajorMismatch,
}

/// Result of assessing Hyprland <-> Noctalia version pairing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyprlandNoctaliaPairing {
    /// Installed Debian `hyprland` version string, if present.
    pub installed_hyprland: Option<String>,
    /// Installed Debian `noctalia` version string, if present.
    pub installed_noctalia: Option<String>,
    /// Recommended target Noctalia v5 version to build/install.
    pub target_noctalia: String,
    /// Latest upstream GitHub release tag, if fetched.
    pub latest_upstream_tag: Option<String>,
    /// Overall pairing verdict.
    pub verdict: PairingVerdict,
    /// Human-readable assessment summary.
    pub summary: String,
    /// Whether a local `.deb` rebuild/install of Noctalia is needed.
    pub rebuild_needed: bool,
}

/// Validated metadata for the latest upstream Noctalia v5 GitHub release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoctaliaReleaseInfo {
    /// Raw GitHub release tag name (e.g. `"v5.6.0"`).
    pub tag_name: String,
    /// Parsed `5.x.y` semantic version of `tag_name`.
    pub version: SemVerCore,
    /// Release web URL pinned to `github.com` / `api.github.com`.
    pub html_url: String,
    /// Optional source tarball URL pinned to `github.com` / `api.github.com`.
    pub tarball_url: Option<String>,
    /// Optional ISO-8601 publication timestamp from GitHub.
    pub published_at: Option<String>,
}

/// Errors produced when fetching or parsing upstream Noctalia release metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoctaliaSyncError {
    /// Failed to spawn `/usr/bin/curl` or encountered an I/O error.
    SpawnFailed(String),
    /// `/usr/bin/curl` exceeded its execution timeout.
    TimedOut,
    /// `/usr/bin/curl` exited with a non-zero exit code.
    CurlFailed {
        /// Exit code returned by `curl`, if terminated normally.
        code: Option<i32>,
        /// Trimmed stderr output from `curl`.
        stderr: String,
    },
    /// Response payload exceeded [`MAX_RELEASE_JSON_BYTES`].
    ResponseTooLarge {
        /// Observed payload size in bytes.
        bytes: usize,
        /// Configured upper bound in bytes.
        limit: usize,
    },
    /// Payload was not valid UTF-8 or valid JSON object.
    InvalidJson(String),
    /// A required field was missing or had an unexpected JSON type.
    MissingField(&'static str),
    /// The release tag was malformed or outside the Noctalia v5 (`5.x.y`) series.
    UnsupportedTag(String),
    /// A URL in the payload failed HTTPS or `github.com`/`api.github.com` host pinning.
    UntrustedUrl {
        /// JSON field name containing the rejected URL.
        field: &'static str,
        /// Rejected URL value.
        url: String,
    },
}

impl fmt::Display for NoctaliaSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpawnFailed(msg) => write!(f, "failed to run {CURL_BIN}: {msg}"),
            Self::TimedOut => write!(f, "{CURL_BIN} timed out fetching Noctalia latest release"),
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
                    "GitHub release payload too large ({bytes} bytes > {limit} byte limit)"
                )
            }
            Self::InvalidJson(msg) => write!(f, "invalid GitHub release JSON: {msg}"),
            Self::MissingField(field) => {
                write!(
                    f,
                    "missing or invalid required field '{field}' in release JSON"
                )
            }
            Self::UnsupportedTag(tag) => {
                write!(
                    f,
                    "unsupported or malformed Noctalia v5 release tag '{tag}'"
                )
            }
            Self::UntrustedUrl { field, url } => {
                write!(
                    f,
                    "untrusted URL in '{field}' (must be HTTPS on github.com or api.github.com): {url}"
                )
            }
        }
    }
}

impl std::error::Error for NoctaliaSyncError {}

/// Assesses compatibility between installed Debian `hyprland` and `noctalia` versions,
/// optionally incorporating live upstream release info.
///
/// Policy:
/// * Installed Noctalia with `major != 5` (or unparseable version) -> [`PairingVerdict::MajorMismatch`], `rebuild_needed = true`.
/// * Noctalia not installed -> [`PairingVerdict::UpdateRecommended`], `rebuild_needed = true`.
/// * Hyprland >= 0.57.0 with installed Noctalia < 5.6.0 -> [`PairingVerdict::MinorSkewWarn`], `rebuild_needed = true`.
/// * Installed Noctalia < 5.6.0 (with Hyprland < 0.57.0 or unknown) -> [`PairingVerdict::UpdateRecommended`], `rebuild_needed = true`.
/// * Installed Noctalia >= 5.6.0 but `< latest_release` -> [`PairingVerdict::UpdateRecommended`], `rebuild_needed = true`.
/// * Hyprland >= 0.57.0 (or compatible) with Noctalia >= 5.6.0 and not behind `latest_release` -> [`PairingVerdict::Aligned`], `rebuild_needed = false`.
pub fn assess_hyprland_noctalia_pairing(
    hyprland_ver: Option<&str>,
    noctalia_ver: Option<&str>,
    latest_release: Option<&NoctaliaReleaseInfo>,
) -> HyprlandNoctaliaPairing {
    let installed_hyprland = hyprland_ver
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let installed_noctalia = noctalia_ver
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let target_version = match latest_release {
        Some(rel) if rel.version.major == 5 && rel.version > MIN_NOCTALIA_FOR_HYPRLAND_057 => {
            rel.version
        }
        _ => MIN_NOCTALIA_FOR_HYPRLAND_057,
    };
    let target_noctalia = if target_version == MIN_NOCTALIA_FOR_HYPRLAND_057 {
        DEFAULT_NOCTALIA_VERSION.to_owned()
    } else {
        target_version.to_string()
    };
    let latest_upstream_tag = latest_release.map(|r| r.tag_name.clone());

    let parsed_hyprland = installed_hyprland
        .as_deref()
        .and_then(parse_debian_upstream_version);
    let hyprland_ge_057 = parsed_hyprland.is_some_and(|h| h >= HYPRLAND_057_THRESHOLD);

    let Some(raw_noctalia) = installed_noctalia.as_deref() else {
        let summary = match installed_hyprland.as_deref() {
            Some(hl) => format!(
                "Hyprland {hl} is installed without Noctalia; build and install Noctalia {target_noctalia}."
            ),
            None => format!(
                "Noctalia is not installed; pinned target release is {target_noctalia} (for Hyprland {DEFAULT_HYPRLAND_REFERENCE})."
            ),
        };
        return HyprlandNoctaliaPairing {
            installed_hyprland,
            installed_noctalia,
            target_noctalia,
            latest_upstream_tag,
            verdict: PairingVerdict::UpdateRecommended,
            summary,
            rebuild_needed: true,
        };
    };

    let Some(noc) = parse_debian_upstream_version(raw_noctalia) else {
        let summary = format!(
            "Installed Noctalia version '{raw_noctalia}' could not be parsed; rebuild Noctalia {target_noctalia}."
        );
        return HyprlandNoctaliaPairing {
            installed_hyprland,
            installed_noctalia,
            target_noctalia,
            latest_upstream_tag,
            verdict: PairingVerdict::MajorMismatch,
            summary,
            rebuild_needed: true,
        };
    };

    if noc.major != 5 {
        let summary = format!(
            "Installed Noctalia {noc} is outside the supported v5 series (major != 5); rebuild Noctalia {target_noctalia}."
        );
        return HyprlandNoctaliaPairing {
            installed_hyprland,
            installed_noctalia,
            target_noctalia,
            latest_upstream_tag,
            verdict: PairingVerdict::MajorMismatch,
            summary,
            rebuild_needed: true,
        };
    }

    if noc < MIN_NOCTALIA_FOR_HYPRLAND_057 {
        if hyprland_ge_057 {
            let hl_disp = installed_hyprland
                .as_deref()
                .unwrap_or(DEFAULT_HYPRLAND_REFERENCE);
            let summary = format!(
                "Minor skew: Hyprland {hl_disp} (>= 0.57) requires Noctalia >= {DEFAULT_NOCTALIA_VERSION}, but {noc} is installed; rebuild Noctalia {target_noctalia}."
            );
            return HyprlandNoctaliaPairing {
                installed_hyprland,
                installed_noctalia,
                target_noctalia,
                latest_upstream_tag,
                verdict: PairingVerdict::MinorSkewWarn,
                summary,
                rebuild_needed: true,
            };
        }

        let summary = format!(
            "Installed Noctalia {noc} is older than pinned baseline {DEFAULT_NOCTALIA_VERSION}; rebuild Noctalia {target_noctalia}."
        );
        return HyprlandNoctaliaPairing {
            installed_hyprland,
            installed_noctalia,
            target_noctalia,
            latest_upstream_tag,
            verdict: PairingVerdict::UpdateRecommended,
            summary,
            rebuild_needed: true,
        };
    }

    if let Some(rel) = latest_release
        && rel.version.major == 5
        && noc < rel.version
    {
        let summary = format!(
            "Installed Noctalia {noc} meets the {DEFAULT_NOCTALIA_VERSION} baseline, but upstream {} is available; rebuild Noctalia {target_noctalia}.",
            rel.tag_name
        );
        return HyprlandNoctaliaPairing {
            installed_hyprland,
            installed_noctalia,
            target_noctalia,
            latest_upstream_tag,
            verdict: PairingVerdict::UpdateRecommended,
            summary,
            rebuild_needed: true,
        };
    }

    let summary = match (installed_hyprland.as_deref(), latest_release) {
        (Some(hl), Some(rel)) => format!(
            "Hyprland {hl} and Noctalia {noc} are aligned (latest upstream: {}).",
            rel.tag_name
        ),
        (Some(hl), None) => {
            format!("Hyprland {hl} and Noctalia {noc} are aligned (>= {DEFAULT_NOCTALIA_VERSION}).")
        }
        (None, Some(rel)) => format!(
            "Noctalia {noc} is aligned with latest upstream {}.",
            rel.tag_name
        ),
        (None, None) => {
            format!("Noctalia {noc} is aligned with pinned baseline {DEFAULT_NOCTALIA_VERSION}.")
        }
    };

    HyprlandNoctaliaPairing {
        installed_hyprland,
        installed_noctalia,
        target_noctalia,
        latest_upstream_tag,
        verdict: PairingVerdict::Aligned,
        summary,
        rebuild_needed: false,
    }
}

/// Validates a Noctalia v5 GitHub release tag (e.g. `"v5.6.0"` or `"5.6.0"`).
///
/// Rejects tags with whitespace, epochs, prerelease suffixes, malformed segments, or `major != 5`.
fn parse_noctalia_v5_release_tag(tag: &str) -> Result<SemVerCore, NoctaliaSyncError> {
    if tag.is_empty() || tag.trim() != tag {
        return Err(NoctaliaSyncError::UnsupportedTag(tag.to_owned()));
    }
    let bare = tag.strip_prefix('v').unwrap_or(tag);
    let Some(ver) = parse_numeric_semver_core(bare) else {
        return Err(NoctaliaSyncError::UnsupportedTag(tag.to_owned()));
    };
    if ver.major != 5 {
        return Err(NoctaliaSyncError::UnsupportedTag(tag.to_owned()));
    }
    Ok(ver)
}

/// Validates that `url` is a clean HTTPS URL pinned strictly to `github.com` or `api.github.com`.
fn validate_pinned_github_url(field: &'static str, url: &str) -> Result<(), NoctaliaSyncError> {
    let err = || NoctaliaSyncError::UntrustedUrl {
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

    // Reject userinfo (`@`), explicit ports (`:`), or anything other than exact pinned hosts.
    if authority.contains('@') || authority.contains(':') {
        return Err(err());
    }
    if !authority.eq_ignore_ascii_case("github.com")
        && !authority.eq_ignore_ascii_case("api.github.com")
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

/// Pure, fail-closed parser for the GitHub `/releases/latest` JSON response.
///
/// Extracts `tag_name`, `html_url`, and optional `tarball_url` / `published_at`.
/// Enforces:
/// * Maximum payload size ([`MAX_RELEASE_JSON_BYTES`]).
/// * Valid Noctalia v5 (`5.x.y`) release tag.
/// * Strict HTTPS host pinning to `github.com` or `api.github.com` for `html_url` and `tarball_url`.
pub fn parse_github_latest_release_json(
    json: &str,
) -> Result<NoctaliaReleaseInfo, NoctaliaSyncError> {
    if json.len() > MAX_RELEASE_JSON_BYTES {
        return Err(NoctaliaSyncError::ResponseTooLarge {
            bytes: json.len(),
            limit: MAX_RELEASE_JSON_BYTES,
        });
    }

    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| NoctaliaSyncError::InvalidJson(e.to_string()))?;
    let Some(obj) = value.as_object() else {
        return Err(NoctaliaSyncError::InvalidJson(
            "top-level JSON value must be an object".to_owned(),
        ));
    };

    let tag_name = obj
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or(NoctaliaSyncError::MissingField("tag_name"))?;
    let version = parse_noctalia_v5_release_tag(tag_name)?;

    let html_url = obj
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .ok_or(NoctaliaSyncError::MissingField("html_url"))?;
    validate_pinned_github_url("html_url", html_url)?;

    let tarball_url = match obj.get("tarball_url") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => {
            validate_pinned_github_url("tarball_url", s)?;
            Some(s.clone())
        }
        Some(_) => {
            return Err(NoctaliaSyncError::InvalidJson(
                "'tarball_url' must be a string or null".to_owned(),
            ));
        }
    };

    let published_at = match obj.get("published_at") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(NoctaliaSyncError::InvalidJson(
                    "'published_at' contains invalid characters".to_owned(),
                ));
            }
            Some(trimmed.to_owned())
        }
        Some(_) => {
            return Err(NoctaliaSyncError::InvalidJson(
                "'published_at' must be a string or null".to_owned(),
            ));
        }
    };

    Ok(NoctaliaReleaseInfo {
        tag_name: tag_name.to_owned(),
        version,
        html_url: html_url.to_owned(),
        tarball_url,
        published_at,
    })
}

/// Builds the fail-closed `/usr/bin/curl` command for querying [`NOCTALIA_RELEASES_API`].
pub fn build_latest_release_curl_cmd() -> Cmd {
    Cmd::parsed(CURL_BIN)
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            "262144",
            "--connect-timeout",
            "5",
            "--max-time",
            "12",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: debian-update",
            "--",
            NOCTALIA_RELEASES_API,
        ])
        .timeout(Duration::from_secs(15))
}

/// Fetches and validates the latest Noctalia v5 GitHub release using a caller-supplied [`CommandRunner`].
pub fn fetch_latest_noctalia_release_with_runner(
    runner: &dyn CommandRunner,
) -> Result<NoctaliaReleaseInfo, NoctaliaSyncError> {
    let cmd = build_latest_release_curl_cmd();
    let output = runner
        .run(&cmd)
        .map_err(|e| NoctaliaSyncError::SpawnFailed(e.to_string()))?;

    if output.timed_out {
        return Err(NoctaliaSyncError::TimedOut);
    }
    if !output.success() {
        return Err(NoctaliaSyncError::CurlFailed {
            code: output.code,
            stderr: output.stderr_text().trim().to_owned(),
        });
    }
    if output.stdout.len() > MAX_RELEASE_JSON_BYTES {
        return Err(NoctaliaSyncError::ResponseTooLarge {
            bytes: output.stdout.len(),
            limit: MAX_RELEASE_JSON_BYTES,
        });
    }

    let body = String::from_utf8(output.stdout).map_err(|_| {
        NoctaliaSyncError::InvalidJson("response body is not valid UTF-8".to_owned())
    })?;

    parse_github_latest_release_json(&body)
}

/// Fail-closed live fetch of the latest Noctalia v5 release from GitHub via `/usr/bin/curl`.
pub fn fetch_latest_noctalia_release() -> Result<NoctaliaReleaseInfo, NoctaliaSyncError> {
    fetch_latest_noctalia_release_with_runner(&SystemRunner)
}

/// Isolated deb822 APT source specification for `pkg.noctalia.dev` on a verified [`DistroProfile`].
///
/// Every `dropin_path` lives under `/etc/apt/sources.list.d/noctalia-*.sources` (permitted by
/// [`AptSourcesDropinWrite`]) and never touches distro-managed source files (`sources.list`,
/// `mx.list`, `debian.list`, `official-package-repositories.list`, `ubuntu.sources`, `system.sources`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoctaliaAptRepoSpec {
    /// Upstream `pkg.noctalia.dev` suite (`"trixie"`, `"resolute"`, `"stonking"`, or `"unstable"`).
    pub suite: &'static str,
    /// Isolated deb822 `.sources` drop-in path (`/etc/apt/sources.list.d/noctalia-<suite>.sources`).
    pub dropin_path: &'static str,
    /// Isolated archive keyring path under `/usr/share/keyrings/`.
    pub keyring_path: &'static str,
    /// Upstream keyring package (`nickh-archive-keyring`).
    pub keyring_package: &'static str,
    /// HTTPS repository URI (`https://pkg.noctalia.dev/apt`).
    pub repo_url: &'static str,
    /// Rendered deb822 `.sources` drop-in file content.
    pub sources_content: String,
    /// Matching local `mmdebstrap` chroot fallback suite (`"trixie"`, `"resolute"`, `"stonking"`, `"forky"`, `"sid"`).
    pub mmdebstrap_fallback_suite: &'static str,
}

fn render_noctalia_deb822_sources(suite: &str) -> String {
    format!(
        "\
# Managed by debian-update
# Isolated pkg.noctalia.dev APT source for Noctalia v5 ({suite}).
Types: deb
URIs: {NOCTALIA_APT_REPO_URL}
Suites: {suite}
Components: main
Signed-By: {NOCTALIA_KEYRING_PATH}
"
    )
}

/// Resolves the isolated `pkg.noctalia.dev` deb822 `.sources` specification for `profile`.
///
/// Supported mappings:
/// * Debian Testing (`forky`) / Sid (`unstable`): `noctalia-unstable.sources`
/// * Debian 13 (`trixie`), MX Linux 25, LMDE 7 (`Gigi`), Devuan 6 (`Excalibur`): `noctalia-trixie.sources`
/// * Ubuntu 26.04 LTS (`resolute`, all official flavors) & Linux Mint 27 («Adrien»): `noctalia-resolute.sources`
/// * Ubuntu 26.10 (`stonking`, all official flavors): `noctalia-stonking.sources`
///
/// Refuses Ubuntu 24.04 LTS (`noble`, `code: "noble-uses-opt-bundle"` — uses the isolated
/// `/opt/norse-apps/hyprland-noctalia/` bundle without a `pkg.noctalia.dev` suite), Pop!_OS
/// (22.04/24.04/26.04 COSMIC), LMDE 6 / Devuan 5 / Debian 12 (Bookworm), Ubuntu 22.04/25.x,
/// FrankenMixed suites, and unknown distributions.
pub fn noctalia_apt_repo_for_distro(
    profile: &DistroProfile,
) -> Result<NoctaliaAptRepoSpec, ShieldRefusal> {
    if profile.track.is_franken_mixed() {
        return Err(ShieldRefusal::DistroBlocked {
            permit_id: AptSourcesDropinWrite::ID,
            distro: profile.kind,
            init: profile.init,
            code: "franken-mixed-sources",
            reason: "Refusing to configure pkg.noctalia.dev on mixed-suite APT sources.".to_owned(),
        });
    }

    if profile.kind == DistroKind::PopOs {
        return Err(ShieldRefusal::DistroBlocked {
            permit_id: AptSourcesDropinWrite::ID,
            distro: profile.kind,
            init: profile.init,
            code: "popos-cosmic-hyprland-blocked",
            reason: "Pop!_OS (COSMIC / cosmic-greeter / xdg-desktop-portal-cosmic) is hard-blocked from Hyprland + Noctalia v5 staging.".to_owned(),
        });
    }

    if profile.base.is_bookworm() {
        return Err(ShieldRefusal::DistroBlocked {
            permit_id: AptSourcesDropinWrite::ID,
            distro: profile.kind,
            init: profile.init,
            code: "bookworm-noctalia-unsupported",
            reason: format!(
                "{} (Bookworm base) lacks C++23 / libwireplumber-0.5 and Hyprland backports required for Noctalia v5.",
                profile.kind.display_name()
            ),
        });
    }

    match (profile.kind, profile.base) {
        (DistroKind::Debian, DebianBase::Forky14) => Ok(NoctaliaAptRepoSpec {
            suite: "unstable",
            dropin_path: "/etc/apt/sources.list.d/noctalia-unstable.sources",
            keyring_path: NOCTALIA_KEYRING_PATH,
            keyring_package: NOCTALIA_KEYRING_PACKAGE,
            repo_url: NOCTALIA_APT_REPO_URL,
            sources_content: render_noctalia_deb822_sources("unstable"),
            mmdebstrap_fallback_suite: "forky",
        }),
        (DistroKind::Debian, DebianBase::Sid) => Ok(NoctaliaAptRepoSpec {
            suite: "unstable",
            dropin_path: "/etc/apt/sources.list.d/noctalia-unstable.sources",
            keyring_path: NOCTALIA_KEYRING_PATH,
            keyring_package: NOCTALIA_KEYRING_PACKAGE,
            repo_url: NOCTALIA_APT_REPO_URL,
            sources_content: render_noctalia_deb822_sources("unstable"),
            mmdebstrap_fallback_suite: "sid",
        }),
        (
            DistroKind::Debian | DistroKind::MxLinux | DistroKind::Lmde | DistroKind::Devuan,
            DebianBase::Trixie13,
        ) => Ok(NoctaliaAptRepoSpec {
            suite: "trixie",
            dropin_path: "/etc/apt/sources.list.d/noctalia-trixie.sources",
            keyring_path: NOCTALIA_KEYRING_PATH,
            keyring_package: NOCTALIA_KEYRING_PACKAGE,
            repo_url: NOCTALIA_APT_REPO_URL,
            sources_content: render_noctalia_deb822_sources("trixie"),
            mmdebstrap_fallback_suite: "trixie",
        }),
        (kind, DebianBase::UbuntuResolute2604)
            if kind.is_ubuntu_official() || kind == DistroKind::LinuxMint =>
        {
            Ok(NoctaliaAptRepoSpec {
                suite: "resolute",
                dropin_path: "/etc/apt/sources.list.d/noctalia-resolute.sources",
                keyring_path: NOCTALIA_KEYRING_PATH,
                keyring_package: NOCTALIA_KEYRING_PACKAGE,
                repo_url: NOCTALIA_APT_REPO_URL,
                sources_content: render_noctalia_deb822_sources("resolute"),
                mmdebstrap_fallback_suite: "resolute",
            })
        }
        (kind, DebianBase::UbuntuStonking2610)
            if kind.is_ubuntu_official() || kind == DistroKind::LinuxMint =>
        {
            Ok(NoctaliaAptRepoSpec {
                suite: "stonking",
                dropin_path: "/etc/apt/sources.list.d/noctalia-stonking.sources",
                keyring_path: NOCTALIA_KEYRING_PATH,
                keyring_package: NOCTALIA_KEYRING_PACKAGE,
                repo_url: NOCTALIA_APT_REPO_URL,
                sources_content: render_noctalia_deb822_sources("stonking"),
                mmdebstrap_fallback_suite: "stonking",
            })
        }
        (_, DebianBase::UbuntuNoble2404) => Err(ShieldRefusal::DistroBlocked {
            permit_id: AptSourcesDropinWrite::ID,
            distro: profile.kind,
            init: profile.init,
            code: "noble-uses-opt-bundle",
            reason: format!(
                "{} (24.04 Noble) has no pkg.noctalia.dev APT suite; it uses the isolated /opt/norse-apps/hyprland-noctalia/ bundle instead.",
                profile.kind.display_name()
            ),
        }),
        (_, DebianBase::UbuntuJammy2204 | DebianBase::UbuntuInterim25xx) => {
            Err(ShieldRefusal::DistroBlocked {
                permit_id: AptSourcesDropinWrite::ID,
                distro: profile.kind,
                init: profile.init,
                code: "ubuntu-base-noctalia-unsupported",
                reason: format!(
                    "{} ({}) is not supported for pkg.noctalia.dev; Upgrade to Ubuntu 24.04 LTS+, 26.04 LTS, or 26.10.",
                    profile.kind.display_name(),
                    profile.base.slug()
                ),
            })
        }
        _ => Err(ShieldRefusal::DistroBlocked {
            permit_id: AptSourcesDropinWrite::ID,
            distro: profile.kind,
            init: profile.init,
            code: "noctalia-unsupported-distro",
            reason: format!(
                "Noctalia v5 repository configuration is blocked on {} ({}).",
                profile.kind.display_name(),
                profile.base.slug()
            ),
        }),
    }
}

/// Returns the minimum Hyprland version supported with Noctalia v5 on `profile`.
///
/// * Ubuntu 26.04 LTS (`resolute` `universe`, `0.53.3+ds-4`, pre-Lua `.conf`): `0.53.0`.
/// * Debian 13 (`trixie-backports`, `0.55.2+ds-1~bpo13+1`, Lua): `0.55.0`.
/// * Ubuntu 26.10 (`stonking` `universe`, `0.56.2+ds-1`, Lua): `0.56.0`.
/// * Debian Testing (`forky`) / Sid (`0.57.2+ds-1`, Lua): `0.57.0`.
#[must_use]
pub const fn min_hyprland_version_for_distro(profile: &DistroProfile) -> SemVerCore {
    match profile.base {
        DebianBase::UbuntuResolute2604 => HYPRLAND_053_CONF_THRESHOLD,
        DebianBase::Trixie13 => HYPRLAND_055_LUA_THRESHOLD,
        DebianBase::UbuntuStonking2610 => HYPRLAND_056_LUA_THRESHOLD,
        _ => HYPRLAND_057_THRESHOLD,
    }
}

/// Returns [`HyprConfigStyle::Conf`](crate::curated::HyprConfigStyle::Conf) when `version` is
/// strictly older than `0.55.0` (per [`crate::debver::compare`]), and
/// [`HyprConfigStyle::Lua`](crate::curated::HyprConfigStyle::Lua) otherwise.
///
/// Ubuntu 26.04 LTS (`resolute` `universe`) ships `hyprland 0.53.3+ds-4`, which predates
/// Hyprland's native `hyprland.lua` runtime and requires `.conf` templates.
#[must_use]
pub fn hypr_config_style_for_version(version: &str) -> crate::curated::HyprConfigStyle {
    if matches!(
        crate::debver::compare(version, "0.55.0"),
        Some(std::cmp::Ordering::Less)
    ) {
        crate::curated::HyprConfigStyle::Conf
    } else {
        crate::curated::HyprConfigStyle::Lua
    }
}

/// Distro-aware Hyprland <-> Noctalia v5 version pairing assessment.
///
/// Uses distro-specific Hyprland minimum baselines:
/// * `0.53.0` on Ubuntu 26.04 LTS (`UbuntuResolute2604`: `universe` ships `0.53.3+ds-4`, `.conf` syntax).
/// * `0.55.0` on Debian 13 (`Trixie13`: `trixie-backports` ships `0.55.2+ds-1~bpo13+1`, Lua syntax).
/// * `0.56.0` on Ubuntu 26.10 (`UbuntuStonking2610`: `universe` ships `0.56.2+ds-1`, Lua syntax).
/// * `0.57.0` on Debian Testing (`forky`) / Sid (`main` ships `0.57.2+ds-1`, Lua syntax).
pub fn assess_hyprland_noctalia_pairing_for_distro(
    profile: &DistroProfile,
    hyprland_ver: Option<&str>,
    noctalia_ver: Option<&str>,
    latest_release: Option<&NoctaliaReleaseInfo>,
) -> HyprlandNoctaliaPairing {
    let min_hypr = min_hyprland_version_for_distro(profile);
    let mut pairing = assess_hyprland_noctalia_pairing(hyprland_ver, noctalia_ver, latest_release);

    let parsed_hypr = pairing
        .installed_hyprland
        .as_deref()
        .and_then(parse_debian_upstream_version);
    let parsed_noc = pairing
        .installed_noctalia
        .as_deref()
        .and_then(parse_debian_upstream_version);

    if let Some(hl) = parsed_hypr {
        if hl < min_hypr {
            let source_hint = match profile.base {
                DebianBase::Trixie13 => "trixie-backports",
                DebianBase::UbuntuResolute2604 | DebianBase::UbuntuStonking2610 => "universe",
                _ => "Debian main",
            };
            let syntax_hint = if min_hypr < HYPRLAND_055_LUA_THRESHOLD {
                ".conf"
            } else {
                "Lua"
            };
            pairing.verdict = PairingVerdict::MinorSkewWarn;
            pairing.rebuild_needed = true;
            pairing.summary = format!(
                "Installed Hyprland {hl} is below the {min_hypr} {syntax_hint} baseline for {} ({}); install Hyprland >= {min_hypr} from {source_hint}.",
                profile.kind.display_name(),
                profile.base.slug()
            );
        } else if let Some(noc) = parsed_noc
            && noc.major == 5
            && noc < MIN_NOCTALIA_FOR_HYPRLAND_057
            && hl >= min_hypr
        {
            pairing.verdict = PairingVerdict::MinorSkewWarn;
            pairing.rebuild_needed = true;
            pairing.summary = format!(
                "Minor skew on {}: Hyprland {hl} (>= {min_hypr}) requires Noctalia >= {DEFAULT_NOCTALIA_VERSION}, but {noc} is installed; upgrade Noctalia to {}.",
                profile.kind.display_name(),
                pairing.target_noctalia
            );
        }
    }

    pairing
}

/// Maps a [`DebianBase`] to the corresponding `pkg.noctalia.dev/deb/<suite>` suite name.
#[must_use]
pub fn pkg_noctalia_suite_for_base(base: DebianBase) -> Option<&'static str> {
    match base {
        DebianBase::Sid => Some("unstable"),
        DebianBase::Trixie13 => Some("trixie"),
        DebianBase::UbuntuResolute2604 => Some("resolute"),
        DebianBase::UbuntuStonking2610 => Some("stonking"),
        _ => None,
    }
}

/// Extracts the lowercase 64-character hex SHA-256 digest of the `Packages` index
/// from a Debian `InRelease` file's `SHA256:` block.
#[must_use]
pub fn parse_inrelease_packages_sha256(inrelease_text: &str) -> Option<String> {
    let mut in_sha256 = false;
    for raw_line in inrelease_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !line.starts_with([' ', '\t']) {
            in_sha256 = line.trim_end() == "SHA256:";
            continue;
        }
        if !in_sha256 {
            continue;
        }
        let mut cols = line.split_whitespace();
        let Some(hash) = cols.next() else {
            continue;
        };
        let Some(size_str) = cols.next() else {
            continue;
        };
        let Some(filename) = cols.next() else {
            continue;
        };
        if cols.next().is_some() || filename != "Packages" {
            continue;
        }
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Parsed `.deb` package entry from a `pkg.noctalia.dev/deb/<suite>/Packages` index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoctaliaPkgDebEntry {
    /// Debian package name (`Package`).
    pub package: String,
    /// Debian package version (`Version`).
    pub version: String,
    /// Relative `.deb` archive path (`Filename`), validated against path traversal.
    pub filename: String,
    /// Lowercase 64-character hex SHA-256 checksum (`SHA256`).
    pub sha256: String,
    /// Archive size in bytes (`Size`).
    pub size: u64,
    /// Optional `Depends` control field.
    pub depends: Option<String>,
    /// Optional `Recommends` control field.
    pub recommends: Option<String>,
}

struct ParsedPackagesStanza {
    architecture: String,
    entry: NoctaliaPkgDebEntry,
}

fn is_safe_pkg_filename(filename: &str) -> bool {
    !filename.is_empty()
        && !filename.starts_with('/')
        && !filename.contains("..")
        && !filename.contains('\\')
        && filename.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn parse_packages_stanza(stanza: &str) -> Option<ParsedPackagesStanza> {
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    let mut architecture: Option<String> = None;
    let mut filename: Option<String> = None;
    let mut sha256: Option<String> = None;
    let mut size: Option<u64> = None;
    let mut depends: Option<String> = None;
    let mut recommends: Option<String> = None;
    let mut current_field: Option<&'static str> = None;

    for line in stanza.lines() {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let cont = line.trim();
            if !cont.is_empty() {
                match current_field {
                    Some("Depends") => {
                        if let Some(d) = depends.as_mut() {
                            if !d.is_empty() {
                                d.push(' ');
                            }
                            d.push_str(cont);
                        }
                    }
                    Some("Recommends") => {
                        if let Some(r) = recommends.as_mut() {
                            if !r.is_empty() {
                                r.push(' ');
                            }
                            r.push_str(cont);
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once(':') else {
            current_field = None;
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        match key {
            "Package" => {
                package = (!val.is_empty()).then(|| val.to_owned());
                current_field = Some("Package");
            }
            "Version" => {
                version = (!val.is_empty()).then(|| val.to_owned());
                current_field = Some("Version");
            }
            "Architecture" => {
                architecture = (!val.is_empty()).then(|| val.to_owned());
                current_field = Some("Architecture");
            }
            "Filename" => {
                if !is_safe_pkg_filename(val) {
                    return None;
                }
                filename = Some(val.to_owned());
                current_field = Some("Filename");
            }
            "SHA256" => {
                if val.len() != 64 || !val.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                sha256 = Some(val.to_ascii_lowercase());
                current_field = Some("SHA256");
            }
            "Size" => {
                size = val.parse::<u64>().ok();
                current_field = Some("Size");
            }
            "Depends" => {
                depends = (!val.is_empty()).then(|| val.to_owned());
                current_field = Some("Depends");
            }
            "Recommends" => {
                recommends = (!val.is_empty()).then(|| val.to_owned());
                current_field = Some("Recommends");
            }
            _ => {
                current_field = None;
            }
        }
    }

    Some(ParsedPackagesStanza {
        architecture: architecture?,
        entry: NoctaliaPkgDebEntry {
            package: package?,
            version: version?,
            filename: filename?,
            sha256: sha256?,
            size: size?,
            depends,
            recommends,
        },
    })
}

/// Parses a `pkg.noctalia.dev/deb/<suite>/Packages` index and resolves the matched
/// `[noctalia, noctalia-data, fonts-noctalia-tabler]` bundle for `arch` with upstream version
/// `>= min_version`.
///
/// Returns `None` if no qualifying `noctalia` stanza exists, any required companion stanza
/// (`noctalia-data` or `fonts-noctalia-tabler`) at the exact same `Version` is missing, or any
/// matched stanza has an invalid `Filename` or `SHA256`.
#[must_use]
pub fn parse_noctalia_packages_bundle(
    packages_text: &str,
    arch: &str,
    min_version: &str,
) -> Option<Vec<NoctaliaPkgDebEntry>> {
    let min_ver_trimmed = min_version.trim().trim_start_matches('v');
    if min_ver_trimmed.is_empty() {
        return None;
    }

    let normalized = if packages_text.contains('\r') {
        std::borrow::Cow::Owned(packages_text.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(packages_text)
    };

    let stanzas: Vec<ParsedPackagesStanza> = normalized
        .split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .filter_map(parse_packages_stanza)
        .collect();

    let mut best_noctalia: Option<&NoctaliaPkgDebEntry> = None;
    for s in &stanzas {
        if s.entry.package != "noctalia" || s.architecture != arch {
            continue;
        }
        let upstream = s.entry.version.split('-').next().unwrap_or("");
        let Some(ord) = crate::debver::compare(upstream, min_ver_trimmed) else {
            continue;
        };
        if ord == std::cmp::Ordering::Less {
            continue;
        }
        if crate::debver::DebVersion::parse(&s.entry.version).is_none() {
            continue;
        }
        let replace = match best_noctalia {
            None => true,
            Some(cur) => {
                crate::debver::compare(&s.entry.version, &cur.version)
                    == Some(std::cmp::Ordering::Greater)
            }
        };
        if replace {
            best_noctalia = Some(&s.entry);
        }
    }

    let noctalia_entry = best_noctalia?.clone();
    let target_version = &noctalia_entry.version;

    let find_companion = |pkg_name: &str| -> Option<NoctaliaPkgDebEntry> {
        stanzas
            .iter()
            .find(|s| {
                s.entry.package == pkg_name
                    && s.entry.version == *target_version
                    && (s.architecture == "all" || s.architecture == arch)
            })
            .map(|s| s.entry.clone())
    };

    let data_entry = find_companion("noctalia-data")?;
    let fonts_entry = find_companion("fonts-noctalia-tabler")?;

    Some(vec![noctalia_entry, data_entry, fonts_entry])
}

/// Removes `noctalia-data` and `fonts-noctalia-tabler` clauses from a comma-separated
/// Debian `Depends` string when merging the three packages into one local `.deb`.
#[must_use]
pub fn rewrite_merged_noctalia_depends(depends: &str) -> String {
    depends
        .split(',')
        .filter_map(|part| {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return None;
            }
            let base = trimmed
                .split('(')
                .next()
                .unwrap_or(trimmed)
                .split_whitespace()
                .next()
                .unwrap_or("");
            if base == "noctalia-data" || base == "fonts-noctalia-tabler" {
                None
            } else {
                Some(trimmed)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use std::io;
    use std::sync::Mutex;

    struct MockRunner {
        recorded: Mutex<Vec<Cmd>>,
        result: Mutex<Option<io::Result<Output>>>,
    }

    impl MockRunner {
        fn returning(result: io::Result<Output>) -> Self {
            Self {
                recorded: Mutex::new(Vec::new()),
                result: Mutex::new(Some(result)),
            }
        }

        fn recorded_cmds(&self) -> Vec<Cmd> {
            self.recorded.lock().map(|g| g.clone()).unwrap_or_default()
        }
    }

    impl CommandRunner for MockRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            if let Ok(mut g) = self.recorded.lock() {
                g.push(cmd.clone());
            }
            match self.result.lock() {
                Ok(mut slot) => slot
                    .take()
                    .unwrap_or_else(|| Err(io::Error::other("no mock response left"))),
                Err(_) => Err(io::Error::other("poisoned mock lock")),
            }
        }
    }

    #[test]
    fn constants_pin_560_and_hyprland_0572() {
        assert_eq!(DEFAULT_NOCTALIA_VERSION, "5.6.0");
        assert_eq!(DEFAULT_HYPRLAND_REFERENCE, "0.57.2+ds-1");
        assert_eq!(
            NOCTALIA_RELEASES_API,
            "https://api.github.com/repos/noctalia-dev/noctalia/releases/latest"
        );
    }

    #[test]
    fn parses_debian_and_upstream_versions() {
        assert_eq!(
            parse_debian_upstream_version("0.57.2+ds-1"),
            Some(SemVerCore::new(0, 57, 2))
        );
        assert_eq!(
            parse_debian_upstream_version("v5.6.0"),
            Some(SemVerCore::new(5, 6, 0))
        );
        assert_eq!(
            parse_debian_upstream_version("5.6.0-1"),
            Some(SemVerCore::new(5, 6, 0))
        );
        assert_eq!(
            parse_debian_upstream_version("1:0.57.2+ds-1"),
            Some(SemVerCore::new(0, 57, 2))
        );
        assert_eq!(
            parse_debian_upstream_version("5.6.0-1~norse1"),
            Some(SemVerCore::new(5, 6, 0))
        );
        assert_eq!(
            parse_debian_upstream_version("5.6"),
            Some(SemVerCore::new(5, 6, 0))
        );
        assert_eq!(
            parse_debian_upstream_version("  V5.6.1+git20261122-1  "),
            Some(SemVerCore::new(5, 6, 1))
        );
    }

    #[test]
    fn rejects_malformed_versions() {
        for bad in [
            "",
            "   ",
            "latest",
            "v",
            ":0.57.2",
            "abc:0.57.2",
            "5",
            "5.6.0.1",
            "5..0",
            "5.6.0a",
        ] {
            assert_eq!(
                parse_debian_upstream_version(bad),
                None,
                "expected None for {bad:?}"
            );
        }
    }

    #[test]
    fn pairing_aligned_for_hyprland_0572_and_noctalia_560() {
        let latest = NoctaliaReleaseInfo {
            tag_name: "v5.6.0".to_owned(),
            version: SemVerCore::new(5, 6, 0),
            html_url: "https://github.com/noctalia-dev/noctalia/releases/tag/v5.6.0".to_owned(),
            tarball_url: Some(
                "https://api.github.com/repos/noctalia-dev/noctalia/tarball/v5.6.0".to_owned(),
            ),
            published_at: Some("2026-11-20T12:00:00Z".to_owned()),
        };

        let pairing = assess_hyprland_noctalia_pairing(
            Some("0.57.2+ds-1"),
            Some("5.6.0-1~norse1"),
            Some(&latest),
        );
        assert_eq!(pairing.verdict, PairingVerdict::Aligned);
        assert!(!pairing.rebuild_needed);
        assert_eq!(pairing.target_noctalia, "5.6.0");
        assert_eq!(pairing.latest_upstream_tag.as_deref(), Some("v5.6.0"));
    }

    #[test]
    fn pairing_minor_skew_warn_when_hyprland_057_and_noctalia_530() {
        let pairing =
            assess_hyprland_noctalia_pairing(Some("0.57.2+ds-1"), Some("5.3.0-1~norse1"), None);
        assert_eq!(pairing.verdict, PairingVerdict::MinorSkewWarn);
        assert!(pairing.rebuild_needed);
        assert_eq!(pairing.target_noctalia, "5.6.0");
    }

    #[test]
    fn pairing_update_recommended_when_behind_latest_upstream() {
        let latest = NoctaliaReleaseInfo {
            tag_name: "v5.6.2".to_owned(),
            version: SemVerCore::new(5, 6, 2),
            html_url: "https://github.com/noctalia-dev/noctalia/releases/tag/v5.6.2".to_owned(),
            tarball_url: None,
            published_at: None,
        };

        let pairing = assess_hyprland_noctalia_pairing(
            Some("0.57.2+ds-1"),
            Some("5.6.0-1~norse1"),
            Some(&latest),
        );
        assert_eq!(pairing.verdict, PairingVerdict::UpdateRecommended);
        assert!(pairing.rebuild_needed);
        assert_eq!(pairing.target_noctalia, "5.6.2");
        assert_eq!(pairing.latest_upstream_tag.as_deref(), Some("v5.6.2"));
    }

    #[test]
    fn pairing_update_recommended_when_noctalia_missing() {
        let pairing = assess_hyprland_noctalia_pairing(Some("0.57.2+ds-1"), None, None);
        assert_eq!(pairing.verdict, PairingVerdict::UpdateRecommended);
        assert!(pairing.rebuild_needed);
        assert_eq!(pairing.target_noctalia, "5.6.0");
    }

    #[test]
    fn pairing_major_mismatch_when_noctalia_not_v5() {
        let v4 = assess_hyprland_noctalia_pairing(Some("0.57.2+ds-1"), Some("4.9.1-1"), None);
        assert_eq!(v4.verdict, PairingVerdict::MajorMismatch);
        assert!(v4.rebuild_needed);

        let v6 = assess_hyprland_noctalia_pairing(Some("0.57.2+ds-1"), Some("6.0.0-1"), None);
        assert_eq!(v6.verdict, PairingVerdict::MajorMismatch);
        assert!(v6.rebuild_needed);
    }

    #[test]
    fn parses_valid_github_latest_release_json() {
        let payload = r#"{
            "tag_name": "v5.6.0",
            "html_url": "https://github.com/noctalia-dev/noctalia/releases/tag/v5.6.0",
            "tarball_url": "https://api.github.com/repos/noctalia-dev/noctalia/tarball/v5.6.0",
            "published_at": "2026-11-20T18:30:00Z"
        }"#;

        let info = parse_github_latest_release_json(payload).expect("valid release JSON");
        assert_eq!(info.tag_name, "v5.6.0");
        assert_eq!(info.version, SemVerCore::new(5, 6, 0));
        assert_eq!(
            info.html_url,
            "https://github.com/noctalia-dev/noctalia/releases/tag/v5.6.0"
        );
        assert_eq!(
            info.tarball_url.as_deref(),
            Some("https://api.github.com/repos/noctalia-dev/noctalia/tarball/v5.6.0")
        );
        assert_eq!(info.published_at.as_deref(), Some("2026-11-20T18:30:00Z"));
    }

    #[test]
    fn parser_allows_optional_fields_absent_or_null() {
        let payload = r#"{
            "tag_name": "v5.6.1",
            "html_url": "https://github.com/noctalia-dev/noctalia/releases/tag/v5.6.1",
            "tarball_url": null
        }"#;

        let info = parse_github_latest_release_json(payload).expect("minimal release JSON");
        assert_eq!(info.version, SemVerCore::new(5, 6, 1));
        assert_eq!(info.tarball_url, None);
        assert_eq!(info.published_at, None);
    }

    #[test]
    fn parser_rejects_non_v5_and_malformed_tags() {
        for bad_tag in ["v4.9.0", "v6.0.0", "v5.6.0-rc1", "nightly", "v5.6.0;id", ""] {
            let payload = format!(
                r#"{{"tag_name":"{bad_tag}","html_url":"https://github.com/noctalia-dev/noctalia/releases/tag/v5.6.0"}}"#
            );
            let err =
                parse_github_latest_release_json(&payload).expect_err("bad tag must be rejected");
            assert!(
                matches!(err, NoctaliaSyncError::UnsupportedTag(_)),
                "expected UnsupportedTag for {bad_tag:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn parser_enforces_github_https_host_pinning() {
        for bad_url in [
            "http://github.com/noctalia-dev/noctalia/releases/tag/v5.6.0",
            "https://evil-github.com/noctalia-dev/noctalia/releases/tag/v5.6.0",
            "https://github.com.evil.example/noctalia-dev/noctalia",
            "https://github.com@evil.example/noctalia-dev/noctalia",
            "https://github.com:8443/noctalia-dev/noctalia",
            "https://github.com/noctalia-dev/../evil",
            "https://github.com/",
        ] {
            let payload = format!(r#"{{"tag_name":"v5.6.0","html_url":"{bad_url}"}}"#);
            let err = parse_github_latest_release_json(&payload)
                .expect_err("untrusted html_url must be rejected");
            assert!(
                matches!(
                    err,
                    NoctaliaSyncError::UntrustedUrl {
                        field: "html_url",
                        ..
                    }
                ),
                "expected UntrustedUrl for html_url {bad_url:?}, got {err:?}"
            );

            let tarball_payload = format!(
                r#"{{"tag_name":"v5.6.0","html_url":"https://github.com/noctalia-dev/noctalia/releases/tag/v5.6.0","tarball_url":"{bad_url}"}}"#
            );
            let err2 = parse_github_latest_release_json(&tarball_payload)
                .expect_err("untrusted tarball_url must be rejected");
            assert!(
                matches!(
                    err2,
                    NoctaliaSyncError::UntrustedUrl {
                        field: "tarball_url",
                        ..
                    }
                ),
                "expected UntrustedUrl for tarball_url {bad_url:?}, got {err2:?}"
            );
        }
    }

    #[test]
    fn curl_cmd_enforces_tls_size_and_timeout_flags() {
        let cmd = build_latest_release_curl_cmd();
        assert_eq!(cmd.program, "/usr/bin/curl");
        let argv = cmd.argv();
        assert!(argv.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(argv.iter().any(|a| a == "--tlsv1.2"));
        assert!(argv.windows(2).any(|w| w == ["--max-filesize", "262144"]));
        assert!(argv.windows(2).any(|w| w == ["--connect-timeout", "5"]));
        assert!(argv.windows(2).any(|w| w == ["--max-time", "12"]));
        assert_eq!(argv.last().map(String::as_str), Some(NOCTALIA_RELEASES_API));
    }

    #[test]
    fn fetch_with_mock_runner_succeeds_and_fails_closed() {
        let ok_json = br#"{"tag_name":"v5.6.0","html_url":"https://github.com/noctalia-dev/noctalia/releases/tag/v5.6.0"}"#;
        let runner = MockRunner::returning(Ok(Output {
            code: Some(0),
            stdout: ok_json.to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        }));
        let info = fetch_latest_noctalia_release_with_runner(&runner).expect("mock fetch ok");
        assert_eq!(info.version, SemVerCore::new(5, 6, 0));
        assert_eq!(runner.recorded_cmds().len(), 1);

        let timeout_runner = MockRunner::returning(Ok(Output {
            code: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: true,
        }));
        assert_eq!(
            fetch_latest_noctalia_release_with_runner(&timeout_runner),
            Err(NoctaliaSyncError::TimedOut)
        );

        let fail_runner = MockRunner::returning(Ok(Output {
            code: Some(22),
            stdout: Vec::new(),
            stderr: b"HTTP 403".to_vec(),
            timed_out: false,
        }));
        assert_eq!(
            fetch_latest_noctalia_release_with_runner(&fail_runner),
            Err(NoctaliaSyncError::CurlFailed {
                code: Some(22),
                stderr: "HTTP 403".to_owned(),
            })
        );

        let huge_runner = MockRunner::returning(Ok(Output {
            code: Some(0),
            stdout: vec![b' '; MAX_RELEASE_JSON_BYTES + 1],
            stderr: Vec::new(),
            timed_out: false,
        }));
        assert_eq!(
            fetch_latest_noctalia_release_with_runner(&huge_runner),
            Err(NoctaliaSyncError::ResponseTooLarge {
                bytes: MAX_RELEASE_JSON_BYTES + 1,
                limit: MAX_RELEASE_JSON_BYTES,
            })
        );
    }

    fn detect_test_profile(
        label: &str,
        os_release: &str,
        sources_path: &str,
        sources_content: &str,
    ) -> DistroProfile {
        let dir = crate::testkit::TempDir::new(label).expect("tempdir");
        let root = crate::sysroot::SysRoot::at(dir.path());
        let os_path = root.path("/etc/os-release");
        std::fs::create_dir_all(os_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(os_path, os_release).expect("write os-release");
        let src_path = root.path(sources_path);
        std::fs::create_dir_all(src_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(src_path, sources_content).expect("write sources");
        std::fs::create_dir_all(root.path("/run/systemd/system")).expect("mkdir systemd");
        DistroProfile::detect(&root)
    }

    #[test]
    fn hypr_config_style_switches_from_conf_to_lua_at_055() {
        use crate::curated::HyprConfigStyle;
        assert_eq!(
            hypr_config_style_for_version("0.53.3+ds-4"),
            HyprConfigStyle::Conf
        );
        assert_eq!(
            hypr_config_style_for_version("0.54.3+ds-1"),
            HyprConfigStyle::Conf
        );
        assert_eq!(
            hypr_config_style_for_version("0.55.0~rc1"),
            HyprConfigStyle::Conf
        );
        assert_eq!(
            hypr_config_style_for_version("0.55.0"),
            HyprConfigStyle::Lua
        );
        assert_eq!(
            hypr_config_style_for_version("0.55.2+ds-1~bpo13+1"),
            HyprConfigStyle::Lua
        );
        assert_eq!(
            hypr_config_style_for_version("0.56.2+ds-1"),
            HyprConfigStyle::Lua
        );
        assert_eq!(
            hypr_config_style_for_version("0.57.2+ds-1"),
            HyprConfigStyle::Lua
        );
    }

    #[test]
    fn distro_noctalia_repo_and_hyprland_floors_cover_ubuntu_24_26_and_debian() {
        let resolute = detect_test_profile(
            "ns-resolute",
            "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nPRETTY_NAME=\"Ubuntu 26.04 LTS\"\n",
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: resolute\nComponents: main universe\n",
        );
        assert_eq!(
            min_hyprland_version_for_distro(&resolute),
            HYPRLAND_053_CONF_THRESHOLD
        );
        let resolute_repo = noctalia_apt_repo_for_distro(&resolute).expect("resolute repo");
        assert_eq!(resolute_repo.suite, "resolute");
        assert_eq!(
            resolute_repo.dropin_path,
            "/etc/apt/sources.list.d/noctalia-resolute.sources"
        );
        let resolute_pair = assess_hyprland_noctalia_pairing_for_distro(
            &resolute,
            Some("0.53.3+ds-4"),
            Some("5.6.0-1"),
            None,
        );
        assert_eq!(resolute_pair.verdict, PairingVerdict::Aligned);
        assert!(!resolute_pair.rebuild_needed);

        let stonking = detect_test_profile(
            "ns-stonking",
            "ID=ubuntu\nVERSION_ID=\"26.10\"\nVERSION_CODENAME=stonking\nPRETTY_NAME=\"Ubuntu 26.10\"\n",
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: stonking\nComponents: main universe\n",
        );
        assert_eq!(stonking.base, DebianBase::UbuntuStonking2610);
        assert_eq!(
            min_hyprland_version_for_distro(&stonking),
            HYPRLAND_056_LUA_THRESHOLD
        );
        let stonking_repo = noctalia_apt_repo_for_distro(&stonking).expect("stonking repo");
        assert_eq!(stonking_repo.suite, "stonking");
        assert_eq!(
            stonking_repo.dropin_path,
            "/etc/apt/sources.list.d/noctalia-stonking.sources"
        );
        assert_eq!(stonking_repo.mmdebstrap_fallback_suite, "stonking");
        assert!(stonking_repo.sources_content.contains("Suites: stonking"));

        let stonking_pair = assess_hyprland_noctalia_pairing_for_distro(
            &stonking,
            Some("0.56.2+ds-1"),
            Some("5.6.0-1"),
            None,
        );
        assert_eq!(stonking_pair.verdict, PairingVerdict::Aligned);
        let stonking_skew = assess_hyprland_noctalia_pairing_for_distro(
            &stonking,
            Some("0.55.0+ds-1"),
            Some("5.6.0-1"),
            None,
        );
        assert_eq!(stonking_skew.verdict, PairingVerdict::MinorSkewWarn);
        assert!(stonking_skew.summary.contains("universe"));

        let noble = detect_test_profile(
            "ns-noble",
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
            "/etc/apt/sources.list.d/ubuntu.sources",
            "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\nComponents: main universe\n",
        );
        let noble_err = noctalia_apt_repo_for_distro(&noble).expect_err("noble has no apt repo");
        assert!(matches!(
            noble_err,
            ShieldRefusal::DistroBlocked {
                code: "noble-uses-opt-bundle",
                ..
            }
        ));

        for (label, ver, codename) in [
            ("ns-jammy", "22.04", "jammy"),
            ("ns-questing", "25.10", "questing"),
        ] {
            let prof = detect_test_profile(
                label,
                &format!(
                    "ID=ubuntu\nVERSION_ID=\"{ver}\"\nVERSION_CODENAME={codename}\nPRETTY_NAME=\"Ubuntu {ver}\"\n"
                ),
                "/etc/apt/sources.list.d/ubuntu.sources",
                &format!(
                    "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: {codename}\nComponents: main universe\n"
                ),
            );
            let err = noctalia_apt_repo_for_distro(&prof).expect_err("jammy/interim blocked");
            match err {
                ShieldRefusal::DistroBlocked { code, reason, .. } => {
                    assert_eq!(code, "ubuntu-base-noctalia-unsupported");
                    assert!(reason.contains("Upgrade to Ubuntu 24.04 LTS+, 26.04 LTS, or 26.10"));
                }
                other => panic!("expected DistroBlocked, got {other:?}"),
            }
        }
    }

    #[test]
    fn pkg_noctalia_suite_mapping_covers_supported_bases() {
        assert_eq!(pkg_noctalia_suite_for_base(DebianBase::Sid), Some("unstable"));
        assert_eq!(pkg_noctalia_suite_for_base(DebianBase::Trixie13), Some("trixie"));
        assert_eq!(
            pkg_noctalia_suite_for_base(DebianBase::UbuntuResolute2604),
            Some("resolute")
        );
        assert_eq!(
            pkg_noctalia_suite_for_base(DebianBase::UbuntuStonking2610),
            Some("stonking")
        );
        assert_eq!(pkg_noctalia_suite_for_base(DebianBase::Forky14), None);
        assert_eq!(pkg_noctalia_suite_for_base(DebianBase::Bookworm12), None);
        assert_eq!(
            pkg_noctalia_suite_for_base(DebianBase::UbuntuNoble2404),
            None
        );
        assert_eq!(pkg_noctalia_suite_for_base(DebianBase::Unknown), None);
    }

    #[test]
    fn parses_inrelease_packages_sha256_and_rejects_malformed() {
        let upper_hash = "A1B2C3D4E5F60718293A4B5C6D7E8F90112233445566778899AABBCCDDEEFF00";
        let inrelease = format!(
            "\
-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Origin: Noctalia
Suite: trixie
MD5Sum:
 d41d8cd98f00b204e9800998ecf8427e 1234 Packages
SHA256:
 0000000000000000000000000000000000000000000000000000000000000000 999 Packages.gz
 {upper_hash} 4210 Packages
-----BEGIN PGP SIGNATURE-----
"
        );
        assert_eq!(
            parse_inrelease_packages_sha256(&inrelease),
            Some(upper_hash.to_ascii_lowercase())
        );

        let missing_packages = "\
SHA256:
 0000000000000000000000000000000000000000000000000000000000000000 999 Packages.gz
";
        assert_eq!(parse_inrelease_packages_sha256(missing_packages), None);

        let bad_hex = "\
SHA256:
 zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz 1234 Packages
";
        assert_eq!(parse_inrelease_packages_sha256(bad_hex), None);
    }

    #[test]
    fn parses_noctalia_packages_bundle_picks_highest_and_validates_safety() {
        let h_bin_old = "1".repeat(64);
        let h_bin_new = "2".repeat(64);
        let h_data = "A".repeat(64);
        let h_fonts = "b".repeat(64);

        let packages = format!(
            "\
Package: noctalia\r
Version: 5.5.0-1\r
Architecture: amd64\r
Filename: pool/main/n/noctalia/noctalia_5.5.0-1_amd64.deb\r
Size: 1000\r
SHA256: {h_bin_old}\r
Depends: noctalia-data (= 5.5.0-1), fonts-noctalia-tabler (= 5.5.0-1), quickshell-git\r
\r
Package: noctalia\r
Version: 5.6.2-1\r
Architecture: amd64\r
Filename: pool/main/n/noctalia/noctalia_5.6.2-1_amd64.deb\r
Size: 2048\r
SHA256: {h_bin_new}\r
Depends: noctalia-data (= 5.6.2-1), fonts-noctalia-tabler (= 5.6.2-1), quickshell-git (>= 0.1)\r
Recommends: grim, slurp\r
\r
Package: noctalia-data\r
Version: 5.6.2-1\r
Architecture: all\r
Filename: pool/main/n/noctalia/noctalia-data_5.6.2-1_all.deb\r
Size: 4096\r
SHA256: {h_data}\r
\r
Package: fonts-noctalia-tabler\r
Version: 5.6.2-1\r
Architecture: all\r
Filename: pool/main/n/noctalia/fonts-noctalia-tabler_5.6.2-1_all.deb\r
Size: 512\r
SHA256: {h_fonts}\r
"
        );

        let bundle = parse_noctalia_packages_bundle(&packages, "amd64", "v5.6.0")
            .expect("valid 5.6.2 bundle");
        assert_eq!(bundle.len(), 3);
        assert_eq!(bundle[0].package, "noctalia");
        assert_eq!(bundle[0].version, "5.6.2-1");
        assert_eq!(bundle[0].size, 2048);
        assert_eq!(
            bundle[0].depends.as_deref(),
            Some("noctalia-data (= 5.6.2-1), fonts-noctalia-tabler (= 5.6.2-1), quickshell-git (>= 0.1)")
        );
        assert_eq!(bundle[0].recommends.as_deref(), Some("grim, slurp"));
        assert_eq!(bundle[1].package, "noctalia-data");
        assert_eq!(bundle[1].sha256, "a".repeat(64));
        assert_eq!(bundle[2].package, "fonts-noctalia-tabler");
        assert_eq!(bundle[2].sha256, h_fonts);

        // min_version filtering rejects 5.6.2 when requiring 5.7.0.
        assert_eq!(
            parse_noctalia_packages_bundle(&packages, "amd64", "5.7.0"),
            None
        );

        // Wrong arch returns None.
        assert_eq!(
            parse_noctalia_packages_bundle(&packages, "arm64", "5.6.0"),
            None
        );

        // Missing companion stanza returns None.
        let missing_fonts = packages
            .split("\n\r\nPackage: fonts-noctalia-tabler")
            .next()
            .expect("prefix");
        assert_eq!(
            parse_noctalia_packages_bundle(missing_fonts, "amd64", "5.6.0"),
            None
        );

        // Unsafe Filename values (leading /, .., \) are rejected.
        for bad_filename in [
            "/etc/passwd",
            "pool/../evil.deb",
            "pool\\evil.deb",
            "pool/bad\x07.deb",
        ] {
            let tampered = packages.replace(
                "pool/main/n/noctalia/noctalia_5.6.2-1_amd64.deb",
                bad_filename,
            );
            assert_eq!(
                parse_noctalia_packages_bundle(&tampered, "amd64", "5.6.0"),
                None,
                "unsafe filename {bad_filename:?} must be rejected"
            );
        }
    }

    #[test]
    fn rewrites_merged_noctalia_depends_dropping_companion_packages() {
        let deps = "quickshell-git (>= 0.1.0), noctalia-data (= 5.6.0-1), fonts-noctalia-tabler(=5.6.0-1), libc6 (>= 2.38), noctalia-data";
        assert_eq!(
            rewrite_merged_noctalia_depends(deps),
            "quickshell-git (>= 0.1.0), libc6 (>= 2.38)"
        );
        assert_eq!(
            rewrite_merged_noctalia_depends("noctalia-data (= 5.6.0-1), fonts-noctalia-tabler"),
            ""
        );
    }
}
