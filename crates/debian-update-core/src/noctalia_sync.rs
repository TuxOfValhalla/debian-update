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

use crate::runner::{Cmd, CommandRunner, SystemRunner};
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

/// Minimum Noctalia v5 version required when paired with Hyprland >= 0.57.0.
pub const MIN_NOCTALIA_FOR_HYPRLAND_057: SemVerCore = SemVerCore::new(5, 6, 0);

/// Minimum Hyprland version that requires Noctalia >= 5.6.0.
pub const HYPRLAND_057_THRESHOLD: SemVerCore = SemVerCore::new(0, 57, 0);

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
}
